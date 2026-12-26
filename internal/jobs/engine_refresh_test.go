package jobs

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/worklimit"
)

// fakeRefreshCounter is graph_refresh_requests and graph_engine_replicas.
type fakeRefreshCounter struct {
	mu        sync.Mutex
	requested int64
	partial   int64
	readErr   error
	replicas  map[string]int64
	seen      map[string]time.Time
}

func (c *fakeRefreshCounter) RequestRefresh(context.Context) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.requested++
	return c.requested, nil
}

func (c *fakeRefreshCounter) RequestPartialRefresh(context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.partial++
	return nil
}

func (c *fakeRefreshCounter) RefreshRequested(context.Context) (int64, int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.requested, c.partial, c.readErr
}

func (c *fakeRefreshCounter) RecordReplica(_ context.Context, id string, covered int64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setReplica(id, covered, time.Now())
	return nil
}

// setReplica records a replica as heard from at seen; the caller holds mu.
func (c *fakeRefreshCounter) setReplica(id string, covered int64, seen time.Time) {
	if c.replicas == nil {
		c.replicas, c.seen = map[string]int64{}, map[string]time.Time{}
	}
	c.replicas[id], c.seen[id] = covered, seen
}

// LiveReplicas honours the window, as the SQL does: a replica silent for
// longer than it is not live.
func (c *fakeRefreshCounter) LiveReplicas(_ context.Context, window time.Duration) (map[string]int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]int64{}
	for k, v := range c.replicas {
		if time.Since(c.seen[k]) <= window {
			out[k] = v
		}
	}
	return out, nil
}

func (c *fakeRefreshCounter) DeregisterReplica(_ context.Context, id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.replicas, id)
	delete(c.seen, id)
	return nil
}

// addReplica registers another replica, heard from at seen.
func (c *fakeRefreshCounter) addReplica(id string, covered int64, seen time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setReplica(id, covered, seen)
}

func (c *fakeRefreshCounter) replica(id string) (int64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.replicas[id]
	return v, ok
}

func (c *fakeRefreshCounter) value() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.requested
}

func (c *fakeRefreshCounter) partials() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.partial
}

func (c *fakeRefreshCounter) failReads(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readErr = err
}

type fakeLoadSetMarker struct {
	mu      sync.Mutex
	version uint64
	err     error
}

func (m *fakeLoadSetMarker) LoadSetState(context.Context) (uint64, bool, time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.version, false, time.Now(), m.err
}

func (m *fakeLoadSetMarker) bump() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.version++
}

// fakeEngine is one process's graph: a sync counter whose syncs can be held.
type fakeEngine struct {
	mu    sync.Mutex
	ready bool
	nodes int64
	syncs atomic.Int64
	hold  chan struct{} // non-nil: each sync waits for a send on it
	err   func(n int64) error
	// readAt is SyncReadAt: when the last sync read the load-set marker.
	readAt time.Time
}

func (e *fakeEngine) Ready() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.ready
}

func (e *fakeEngine) NodeCount() int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.nodes
}

func (e *fakeEngine) SyncReadAt() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.readAt
}

func (e *fakeEngine) setReadAt(t time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.readAt = t
}

func (e *fakeEngine) Sync(ctx context.Context) error {
	n := e.syncs.Add(1)
	if e.hold != nil {
		select {
		case <-e.hold:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if e.err != nil {
		if err := e.err(n); err != nil {
			return err
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ready = true
	return nil
}

// fakeClock is the refresher's debounce clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newTestRefresher(e *fakeEngine, c *fakeRefreshCounter, m *fakeLoadSetMarker) *EngineRefresher {
	r := NewEngineRefresher(e, e, c, m, c)
	r.interval, r.jitter, r.retryBase, r.retryMax = 5*time.Millisecond, 0, time.Millisecond, 4*time.Millisecond
	r.stagger = func() time.Duration { return 0 }
	r.replicaPoll, r.heartbeatEvery = time.Millisecond, time.Millisecond
	return r
}

func runHeartbeat(t *testing.T, r *EngineRefresher) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); r.RunHeartbeat(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
}

func runLoop(t *testing.T, r *EngineRefresher) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
}

// The loop's interval, jitter, retry, partial debounce and stagger are the
// deployed ones.
func TestEngineRefreshTimingIsPinned(t *testing.T) {
	r := NewEngineRefresher(&fakeEngine{}, &fakeEngine{}, &fakeRefreshCounter{}, &fakeLoadSetMarker{}, nil)
	require.Equal(t, 10*time.Second, r.interval)
	require.Equal(t, 3*time.Second, r.jitter)
	require.Equal(t, 5*time.Second, r.retryBase)
	require.Equal(t, 2*time.Minute, r.retryMax)
	require.Equal(t, 5*time.Minute, r.partialEvery)
	require.Equal(t, 5*time.Minute, r.WithPartialRefreshInterval(0).partialEvery, "unset keeps the default")
	for range 100 {
		d := r.jittered(r.interval)
		require.GreaterOrEqual(t, d, 7*time.Second)
		require.Less(t, d, 13*time.Second)
		s := r.stagger()
		require.GreaterOrEqual(t, s, 30*time.Second)
		require.Less(t, s, 60*time.Second)
	}
	require.Equal(t, 30*time.Second, r.heartbeatEvery)
	require.Equal(t, 150*time.Second, engineReplicaWindow, "five missed 30-second beats")
	require.GreaterOrEqual(t, engineReplicaWindow, 4*engineHeartbeatInterval,
		"a live replica that misses a beat or two must still count, or it drops out and reads as confirmed")
	require.Less(t, engineReplicaWindow, trackedRefreshWait,
		"a crashed replica must stop counting well inside the wait, not hold every tracked refresh for all of it")
	require.Equal(t, 7*time.Minute, NewEngineRefresher(&fakeEngine{}, &fakeEngine{}, &fakeRefreshCounter{}, &fakeLoadSetMarker{}, nil).
		WithPartialRefreshInterval(7*time.Minute).partialEvery)
}

func TestEngineRefresh_CounterBumpTriggersRebuild(t *testing.T) {
	e, c, m := &fakeEngine{}, &fakeRefreshCounter{}, &fakeLoadSetMarker{version: 3}
	e.nodes = 5
	r := newTestRefresher(e, c, m)
	require.NoError(t, r.Refresh(t.Context()))
	require.EqualValues(t, 1, e.syncs.Load())

	synced, _, err := r.Poll(t.Context())
	require.NoError(t, err)
	require.False(t, synced, "nothing was requested since the last sync")

	_, err = c.RequestRefresh(t.Context())
	require.NoError(t, err)
	synced, reason, err := r.Poll(t.Context())
	require.NoError(t, err)
	require.True(t, synced)
	require.Equal(t, "requested", reason)
	require.EqualValues(t, 2, e.syncs.Load())

	synced, _, err = r.Poll(t.Context())
	require.NoError(t, err)
	require.False(t, synced, "one sync covers the request")
}

// A full sweep's request syncs at once; partial requests sync at most once per
// partial interval after the last sync, and only after this replica's stagger
// delay, so a sync wave costs one sync per interval, not one per minute, and
// replicas do not read ClickHouse together.
func TestEngineRefresh_PartialRequestsAreDebouncedAndStaggered(t *testing.T) {
	ctx := t.Context()
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	e, c := &fakeEngine{nodes: 5}, &fakeRefreshCounter{}
	r := newTestRefresher(e, c, &fakeLoadSetMarker{})
	r.now, r.partialEvery = clock.now, 5*time.Minute
	r.stagger = func() time.Duration { return 45 * time.Second }
	c.addReplica("other-replica", 0, time.Now()) // so this replica staggers
	require.NoError(t, r.Refresh(ctx))

	poll := func() (bool, string) {
		synced, reason, err := r.Poll(ctx)
		require.NoError(t, err)
		return synced, reason
	}
	clock.advance(time.Minute)
	require.NoError(t, c.RequestPartialRefresh(ctx))
	synced, _ := poll()
	require.False(t, synced, "a partial within the interval of the last sync waits")
	clock.advance(3*time.Minute + 59*time.Second)
	synced, _ = poll()
	require.False(t, synced, "still within the interval")
	clock.advance(time.Second)
	synced, reason := poll()
	require.True(t, synced)
	require.Equal(t, "partial", reason)

	// A wave: partials keep arriving, one sync per interval.
	for range 4 {
		clock.advance(time.Minute)
		require.NoError(t, c.RequestPartialRefresh(ctx))
		synced, _ = poll()
		require.False(t, synced)
	}
	clock.advance(time.Minute)
	synced, _ = poll()
	require.True(t, synced, "one sync once the interval has passed")
	require.EqualValues(t, 3, e.syncs.Load())

	// Long after the last sync, a partial still waits for this replica's stagger.
	clock.advance(time.Hour)
	require.NoError(t, c.RequestPartialRefresh(ctx))
	synced, _ = poll()
	require.False(t, synced, "the stagger delays a partial even when the interval has passed")
	clock.advance(45 * time.Second)
	synced, _ = poll()
	require.True(t, synced)

	// A full sweep is never debounced.
	require.NoError(t, c.RequestPartialRefresh(ctx))
	_, err := c.RequestRefresh(ctx)
	require.NoError(t, err)
	synced, reason = poll()
	require.True(t, synced)
	require.Equal(t, "requested", reason)
	synced, _ = poll()
	require.False(t, synced, "the full sync covered the pending partial too")
}

// A single engine (the default, in process) does not stagger: there is no
// other replica to keep its ClickHouse reads apart from.
func TestEngineRefresh_SingleEngineDoesNotStagger(t *testing.T) {
	ctx := t.Context()
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	e, c := &fakeEngine{nodes: 5}, &fakeRefreshCounter{}
	r := newTestRefresher(e, c, &fakeLoadSetMarker{})
	r.now, r.partialEvery = clock.now, 5*time.Minute
	r.stagger = func() time.Duration { return 45 * time.Second }
	require.NoError(t, r.Refresh(ctx))
	clock.advance(time.Hour)
	require.NoError(t, c.RequestPartialRefresh(ctx))
	synced, reason, err := r.Poll(ctx)
	require.NoError(t, err)
	require.True(t, synced, "only this replica is live, so no stagger")
	require.Equal(t, "partial", reason)
}

// The debounce counts from the sync's completion: a build that took most of
// the interval is not followed at once by another.
func TestEngineRefresh_PartialDebounceCountsFromCompletion(t *testing.T) {
	ctx := t.Context()
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	c := &fakeRefreshCounter{}
	e := &fakeEngine{nodes: 5, err: func(int64) error { clock.advance(4 * time.Minute); return nil }}
	r := newTestRefresher(e, c, &fakeLoadSetMarker{})
	r.now, r.partialEvery = clock.now, 5*time.Minute
	require.NoError(t, r.Refresh(ctx)) // starts at T, completes at T+4m
	require.NoError(t, c.RequestPartialRefresh(ctx))
	clock.advance(2 * time.Minute) // T+6m: 6 min after the start, 2 after completion
	synced, _, err := r.Poll(ctx)
	require.NoError(t, err)
	require.False(t, synced, "counted from completion, only 2 of 5 minutes have passed")
	clock.advance(3 * time.Minute)
	synced, reason, err := r.Poll(ctx)
	require.NoError(t, err)
	require.True(t, synced)
	require.Equal(t, "partial", reason)
}

// A partial requested while a full build runs is not covered by that build
// (the counters were read before it started): it is still pending after it,
// and debounced like any other partial.
func TestEngineRefresh_PartialDuringFullBuildStaysPending(t *testing.T) {
	ctx := t.Context()
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	c := &fakeRefreshCounter{}
	e := &fakeEngine{nodes: 5}
	r := newTestRefresher(e, c, &fakeLoadSetMarker{})
	r.now, r.partialEvery = clock.now, 5*time.Minute
	require.NoError(t, r.Refresh(ctx))
	_, err := c.RequestRefresh(ctx)
	require.NoError(t, err)
	e.err = func(int64) error { return c.RequestPartialRefresh(ctx) } // lands during the build
	synced, reason, err := r.Poll(ctx)
	require.NoError(t, err)
	require.True(t, synced)
	require.Equal(t, "requested", reason)
	e.err = nil
	synced, _, err = r.Poll(ctx)
	require.NoError(t, err)
	require.False(t, synced, "pending, but within the interval of the full build")
	clock.advance(5 * time.Minute)
	synced, reason, err = r.Poll(ctx)
	require.NoError(t, err)
	require.True(t, synced, "the partial from during the build is synced, not lost")
	require.Equal(t, "partial", reason)
}

// A wake (an in-process request) does not cut a failure backoff short.
func TestEngineRefresh_WakeRespectsBackoff(t *testing.T) {
	e := &fakeEngine{nodes: 5, err: func(int64) error { return errors.New("clickhouse unavailable") }}
	r := newTestRefresher(e, &fakeRefreshCounter{}, &fakeLoadSetMarker{})
	r.retryBase, r.retryMax = 40*time.Millisecond, 40*time.Millisecond
	runLoop(t, r)
	time.Sleep(10 * time.Millisecond)
	for range 50 {
		r.poke()
		time.Sleep(4 * time.Millisecond)
	}
	require.LessOrEqual(t, e.syncs.Load(), int64(8), "a wake must not retry a failing sync before its backoff")
	require.GreaterOrEqual(t, e.syncs.Load(), int64(2))
}

// The old RefreshID rule: a request recorded while a build runs may postdate
// the build's read of ClickHouse, so it builds again.
func TestEngineRefresh_RequestDuringBuildBuildsAgain(t *testing.T) {
	e, c, m := &fakeEngine{hold: make(chan struct{}), nodes: 5}, &fakeRefreshCounter{}, &fakeLoadSetMarker{}
	r := newTestRefresher(e, c, m)
	_, err := c.RequestRefresh(t.Context())
	require.NoError(t, err)
	runLoop(t, r)

	require.Eventually(t, func() bool { return e.syncs.Load() == 1 }, 5*time.Second, time.Millisecond)
	_, err = c.RequestRefresh(t.Context()) // lands while the first build is held
	require.NoError(t, err)
	e.hold <- struct{}{}
	require.Eventually(t, func() bool { return e.syncs.Load() == 2 }, 5*time.Second, time.Millisecond)
	e.hold <- struct{}{}
	time.Sleep(50 * time.Millisecond)
	require.EqualValues(t, 2, e.syncs.Load(), "two requests, two builds: no more")
}

func TestEngineRefresh_DueRules(t *testing.T) {
	ctx := t.Context()
	t.Run("nothing ready yet", func(t *testing.T) {
		r := newTestRefresher(&fakeEngine{}, &fakeRefreshCounter{}, &fakeLoadSetMarker{})
		due, reason := r.due(ctx)
		require.True(t, due)
		require.Equal(t, "not_ready", reason)
	})
	t.Run("a warm start has no counted sync", func(t *testing.T) {
		r := newTestRefresher(&fakeEngine{ready: true, nodes: 5}, &fakeRefreshCounter{}, &fakeLoadSetMarker{})
		due, reason := r.due(ctx)
		require.True(t, due)
		require.Equal(t, "not_counted", reason)
	})
	t.Run("an unreadable counter keeps the graph", func(t *testing.T) {
		e, c := &fakeEngine{nodes: 5}, &fakeRefreshCounter{}
		r := newTestRefresher(e, c, &fakeLoadSetMarker{})
		require.NoError(t, r.Refresh(ctx))
		c.failReads(errors.New("postgres down"))
		due, _ := r.due(ctx)
		require.False(t, due)
	})
	t.Run("a sync with an unreadable counter covers nothing", func(t *testing.T) {
		e, c := &fakeEngine{nodes: 5}, &fakeRefreshCounter{}
		r := newTestRefresher(e, c, &fakeLoadSetMarker{})
		c.failReads(errors.New("postgres down"))
		require.NoError(t, r.Refresh(ctx))
		c.failReads(nil)
		due, reason := r.due(ctx)
		require.True(t, due)
		require.Equal(t, "not_counted", reason)
	})
	t.Run("an empty graph follows the marker", func(t *testing.T) {
		e, m := &fakeEngine{}, &fakeLoadSetMarker{version: 4}
		r := newTestRefresher(e, &fakeRefreshCounter{}, m)
		require.NoError(t, r.Refresh(ctx))
		due, _ := r.due(ctx)
		require.False(t, due)
		m.bump()
		due, reason := r.due(ctx)
		require.True(t, due)
		require.Equal(t, "empty_graph_load_set_moved", reason)
	})
	t.Run("a populated graph waits for a request", func(t *testing.T) {
		e, m := &fakeEngine{nodes: 5}, &fakeLoadSetMarker{version: 4}
		r := newTestRefresher(e, &fakeRefreshCounter{}, m)
		require.NoError(t, r.Refresh(ctx))
		m.bump()
		due, _ := r.due(ctx)
		require.False(t, due, "a marker move alone waits for the correlate request that follows it")
	})
}

// A failed sync is retried, never dropped: the graph is rebuilt only on request.
func TestEngineRefresh_FailedSyncIsRetried(t *testing.T) {
	e := &fakeEngine{nodes: 5, err: func(n int64) error {
		if n < 3 {
			return errors.New("clickhouse unavailable")
		}
		return nil
	}}
	r := newTestRefresher(e, &fakeRefreshCounter{}, &fakeLoadSetMarker{})
	runLoop(t, r)
	require.Eventually(t, func() bool { _, ok := r.covered(); return ok }, 5*time.Second, time.Millisecond)
	require.EqualValues(t, 3, e.syncs.Load())
}

// A sync that cannot read the counters (Postgres down, or the binary running
// before migration 00067) backs off like a failure instead of reading the
// whole load set every poll, and a wake does not cut the backoff short.
func TestEngineRefresh_UncountedSyncBacksOff(t *testing.T) {
	e, c := &fakeEngine{nodes: 5}, &fakeRefreshCounter{}
	c.failReads(errors.New(`relation "graph_refresh_requests" does not exist`))
	r := newTestRefresher(e, c, &fakeLoadSetMarker{})
	r.retryBase, r.retryMax = 40*time.Millisecond, 40*time.Millisecond
	runLoop(t, r)
	time.Sleep(10 * time.Millisecond)
	for range 50 {
		r.poke()
		time.Sleep(4 * time.Millisecond)
	}
	// Without the backoff, 5 ms polls (and the wakes) would sync about 40 times.
	require.LessOrEqual(t, e.syncs.Load(), int64(8), "an uncounted sync must back off, and wakes must respect it")
	require.GreaterOrEqual(t, e.syncs.Load(), int64(2), "and still retry")
}

func TestEngineRefresh_RequestAndWait(t *testing.T) {
	t.Run("syncs after the request", func(t *testing.T) {
		e, c := &fakeEngine{nodes: 5}, &fakeRefreshCounter{}
		r := newTestRefresher(e, c, &fakeLoadSetMarker{})
		require.NoError(t, r.RequestAndWait(t.Context()))
		require.EqualValues(t, 1, e.syncs.Load())
		require.EqualValues(t, 1, c.value())
		built, ok := r.covered()
		require.True(t, ok)
		require.EqualValues(t, 1, built)
	})
	t.Run("returns the sync's error", func(t *testing.T) {
		boom := errors.New("clickhouse unavailable")
		e := &fakeEngine{err: func(int64) error { return boom }}
		r := newTestRefresher(e, &fakeRefreshCounter{}, &fakeLoadSetMarker{})
		require.ErrorIs(t, r.RequestAndWait(t.Context()), boom)
	})
	t.Run("a build running before the request does not cover it", func(t *testing.T) {
		e, c := &fakeEngine{hold: make(chan struct{}), nodes: 5}, &fakeRefreshCounter{}
		r := newTestRefresher(e, c, &fakeLoadSetMarker{})
		first := make(chan error, 1)
		go func() { first <- r.Refresh(t.Context()) }()
		require.Eventually(t, func() bool { return e.syncs.Load() == 1 }, 5*time.Second, time.Millisecond)
		waited := make(chan error, 1)
		go func() { waited <- r.RequestAndWait(t.Context()) }()
		e.hold <- struct{}{}
		require.NoError(t, <-first)
		e.hold <- struct{}{}
		require.NoError(t, <-waited)
		require.EqualValues(t, 2, e.syncs.Load())
	})
}

// A tracked refresh is ready only once every replica seen recently covers it.
// A replica that never does leaves it unconfirmed, never ready.
func TestEngineRefresh_RequestAndWaitCoversEveryReplica(t *testing.T) {
	shared := &fakeRefreshCounter{}
	a := newTestRefresher(&fakeEngine{nodes: 5}, shared, &fakeLoadSetMarker{})
	bEngine := &fakeEngine{nodes: 5}
	b := newTestRefresher(bEngine, shared, &fakeLoadSetMarker{})
	require.NoError(t, b.Refresh(t.Context())) // b is live, covering request 0

	done := make(chan error, 1)
	go func() { done <- a.RequestAndWait(t.Context()) }()
	select {
	case err := <-done:
		t.Fatalf("ready before replica b rebuilt: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	runLoop(t, b) // b polls, sees the request, rebuilds and records it
	require.NoError(t, <-done)
	require.GreaterOrEqual(t, bEngine.syncs.Load(), int64(2))

	stuck := &fakeRefreshCounter{}
	stuck.addReplica("silent-replica", 0, time.Now())
	c := newTestRefresher(&fakeEngine{nodes: 5}, stuck, &fakeLoadSetMarker{})
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, c.RequestAndWait(ctx), ErrReplicasUnconfirmed)

	// Silent for longer than the whole wait: gone, no longer waited for.
	gone := &fakeRefreshCounter{}
	gone.addReplica("gone-replica", 0, time.Now().Add(-engineReplicaWindow-time.Second))
	d := newTestRefresher(&fakeEngine{nodes: 5}, gone, &fakeLoadSetMarker{})
	require.NoError(t, d.RequestAndWait(t.Context()))
}

// A replica whose syncs keep failing stays live through its heartbeat, so it
// blocks the confirmation instead of dropping out of the window.
func TestEngineRefresh_FailingReplicaIsUnconfirmed(t *testing.T) {
	shared := &fakeRefreshCounter{}
	a := newTestRefresher(&fakeEngine{nodes: 5}, shared, &fakeLoadSetMarker{})
	b := newTestRefresher(&fakeEngine{nodes: 5, err: func(int64) error { return errors.New("clickhouse unavailable") }}, shared, &fakeLoadSetMarker{})
	runHeartbeat(t, b)
	runLoop(t, b)
	require.Eventually(t, func() bool { _, ok := shared.replica(b.id); return ok }, time.Second, time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, a.RequestAndWait(ctx), ErrReplicasUnconfirmed)
	covered, _ := shared.replica(b.id)
	require.Equal(t, int64(coveredUnknown), covered, "a replica that never synced covers nothing")
}

// A replica in the middle of a long build, which read the counters before the
// request, heartbeats throughout and confirms only after a build that started
// after the request.
func TestEngineRefresh_MidBuildReplicaConfirmsOnlyAfterItsNextBuild(t *testing.T) {
	shared := &fakeRefreshCounter{}
	a := newTestRefresher(&fakeEngine{nodes: 5}, shared, &fakeLoadSetMarker{})
	bEngine := &fakeEngine{nodes: 5, hold: make(chan struct{})}
	b := newTestRefresher(bEngine, shared, &fakeLoadSetMarker{})
	runHeartbeat(t, b)
	runLoop(t, b)
	require.Eventually(t, func() bool { return bEngine.syncs.Load() == 1 }, time.Second, time.Millisecond) // held

	done := make(chan error, 1)
	go func() { done <- a.RequestAndWait(t.Context()) }()
	time.Sleep(50 * time.Millisecond)
	bEngine.hold <- struct{}{} // the old build completes; it read the counters before the request
	select {
	case err := <-done:
		t.Fatalf("confirmed by a build that started before the request: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	require.Eventually(t, func() bool { return bEngine.syncs.Load() == 2 }, time.Second, time.Millisecond)
	bEngine.hold <- struct{}{}
	require.NoError(t, <-done)
}

// A clean shutdown deregisters the replica, so a restart leaves no ghost for
// tracked refreshes to wait for, and no beat after that re-inserts the row (a
// tracked refresh can still finish a sync during the River stop).
func TestEngineRefresh_HeartbeatDeregistersOnShutdown(t *testing.T) {
	c := &fakeRefreshCounter{}
	r := newTestRefresher(&fakeEngine{}, c, &fakeLoadSetMarker{})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); r.RunHeartbeat(ctx) }()
	require.Eventually(t, func() bool { _, ok := c.replica(r.id); return ok }, time.Second, time.Millisecond)
	cancel()
	<-done
	r.AwaitDeregistered()
	_, ok := c.replica(r.id)
	require.False(t, ok)
	require.NoError(t, r.Refresh(t.Context())) // a tracked refresh finishing during Stop
	_, ok = c.replica(r.id)
	require.False(t, ok, "a sync after deregistration must not re-insert the row")
}

// A build admitted at the last moment of the admission window must still have
// its whole execution budget, and an empty graph asks for admission priority.
func TestEngineSyncContext(t *testing.T) {
	ctx, cancel := engineSyncContext(t.Context(), fakeEngineState{ready: true, nodes: 5})
	defer cancel()
	deadline, ok := ctx.Deadline()
	require.True(t, ok)
	latest := worklimit.LatestStart(ctx)
	require.False(t, latest.IsZero(), "graph admission must be bounded")
	require.GreaterOrEqual(t, deadline.Sub(latest), graphExecution)
	require.False(t, worklimit.AdmissionPriority(ctx))

	for _, state := range []EngineState{nil, fakeEngineState{ready: true}, fakeEngineState{nodes: 5}} {
		ctx, cancel := engineSyncContext(t.Context(), state)
		require.True(t, worklimit.AdmissionPriority(ctx))
		cancel()
	}
}

// Defaults are unchanged: in one all-lanes process the engine refreshes as soon
// as a full correlate sweep completes, as the graph_rebuild job it replaces
// did, not at its next 10-second poll.
func TestInProcessEngineRefreshesAsSoonAsCorrelateCompletes(t *testing.T) {
	e, c := &fakeEngine{nodes: 5}, &fakeRefreshCounter{}
	r := NewEngineRefresher(e, e, c, &fakeLoadSetMarker{}, nil) // the deployed timing
	require.NoError(t, r.Refresh(t.Context()))
	runLoop(t, r)

	w := &CorrelateWorker{correlate: &fakeCorrelator{}, refresh: graphRefreshRequest(Deps{EngineRefresh: r})}
	start := time.Now()
	require.NoError(t, w.Work(t.Context(), correlateJob(time.Now(), nil)))
	require.Eventually(t, func() bool { return e.syncs.Load() == 2 }, 2*time.Second, time.Millisecond)
	require.Less(t, time.Since(start), engineRefreshInterval-engineRefreshJitter, "the sweep's request must wake the loop")
}
