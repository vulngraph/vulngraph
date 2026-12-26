package jobs

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"
)

// memLeases is an in-memory lease store with a settable clock and failures.
type memLeases struct {
	mu        sync.Mutex
	now       func() time.Time
	held      map[string]memLease
	acquireOK bool // false: Acquire errors
	renewErr  error
	renews    int
	released  []string
}

type memLease struct {
	holder  string
	expires time.Time
}

func newMemLeases() *memLeases {
	return &memLeases{now: time.Now, held: map[string]memLease{}, acquireOK: true}
}

func (m *memLeases) Acquire(_ context.Context, lane, holder string, _ int64, ttl time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.acquireOK {
		return false, errors.New("pg down")
	}
	if l, ok := m.held[lane]; ok && l.expires.After(m.now()) {
		return false, nil
	}
	m.held[lane] = memLease{holder: holder, expires: m.now().Add(ttl)}
	return true, nil
}

func (m *memLeases) Renew(_ context.Context, lane, holder string, ttl time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.renews++
	if m.renewErr != nil {
		return false, m.renewErr
	}
	l, ok := m.held[lane]
	if !ok || l.holder != holder {
		return false, nil
	}
	m.held[lane] = memLease{holder: holder, expires: m.now().Add(ttl)}
	return true, nil
}

func (m *memLeases) Release(_ context.Context, lane, holder string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l, ok := m.held[lane]; ok && l.holder == holder {
		delete(m.held, lane)
	}
	m.released = append(m.released, lane)
	return nil
}

func (m *memLeases) steal(lane string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.held[lane] = memLease{holder: "another process", expires: m.now().Add(time.Hour)}
}

func testLeaseMiddleware(leases laneLeases) *leaseMiddleware {
	return &leaseMiddleware{leases: leases, lanes: singletonLanes, ttl: 200 * time.Millisecond, renewEvery: 20 * time.Millisecond, busy: laneLeaseBusySnooze}
}

// The singleton lanes are the ones the scaling design names, each a real
// queue with one worker per process, so the lease only adds the cross-process
// half of a guarantee the lane already makes.
func TestSingletonLanesAreTheOneWorkerLanes(t *testing.T) {
	require.Equal(t, map[string]bool{
		queueCorrelate: true, queueReenrich: true, queueDangling: true, queueAdjudicate: true,
		queueDrift: true, queueFeeds: true, queueMaintain: true,
	}, singletonLanes)
	for lane := range singletonLanes {
		require.Equal(t, 1, queueWorkerCounts[lane], lane)
	}
	require.True(t, singletonLanes[ReenrichAllArgs{}.InsertOpts().Queue], "the reenrich coordinator is leased")
	require.True(t, singletonLanes[CorrelateArgs{}.InsertOpts().Queue])
}

// Two processes overlapping during a deploy: the second's job on the same lane
// snoozes, spending no attempt, and never starts.
func TestLeaseMiddleware_PreventsADoubleRun(t *testing.T) {
	leases := newMemLeases()
	first, second := testLeaseMiddleware(leases), testLeaseMiddleware(leases)
	running, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- first.Work(t.Context(), &rivertype.JobRow{ID: 1, Queue: queueCorrelate}, func(context.Context) error {
			close(running)
			<-release
			return nil
		})
	}()
	<-running
	err := second.Work(t.Context(), &rivertype.JobRow{ID: 2, Queue: queueCorrelate}, func(context.Context) error {
		t.Fatal("a second correlate started while the first held the lane")
		return nil
	})
	var snooze *river.JobSnoozeError
	require.ErrorAs(t, err, &snooze)
	require.Equal(t, laneLeaseBusySnooze, snooze.Duration)

	// Another singleton lane is not blocked by this one.
	ran := false
	require.NoError(t, second.Work(t.Context(), &rivertype.JobRow{ID: 3, Queue: queueDangling}, func(context.Context) error { ran = true; return nil }))
	require.True(t, ran)

	close(release)
	require.NoError(t, <-done)
	ran = false
	require.NoError(t, second.Work(t.Context(), &rivertype.JobRow{ID: 2, Queue: queueCorrelate}, func(context.Context) error { ran = true; return nil }))
	require.True(t, ran, "the lane is free once the first job released it")
}

func TestLeaseMiddleware_ExpiredLeaseIsTakenOver(t *testing.T) {
	leases := newMemLeases()
	leases.held[queueFeeds] = memLease{holder: "a killed process", expires: time.Now().Add(-time.Second)}
	ran := false
	require.NoError(t, testLeaseMiddleware(leases).Work(t.Context(), &rivertype.JobRow{ID: 1, Queue: queueFeeds}, func(context.Context) error { ran = true; return nil }))
	require.True(t, ran)
	require.NotContains(t, leases.held, queueFeeds, "released after the run")
}

func TestLeaseMiddleware_OtherLanesPassThrough(t *testing.T) {
	leases := newMemLeases()
	leases.acquireOK = false
	for _, queue := range []string{queueSync, queueEnrich, queueRespond, queueGraph} {
		ran := false
		require.NoError(t, testLeaseMiddleware(leases).Work(t.Context(), &rivertype.JobRow{Queue: queue}, func(context.Context) error { ran = true; return nil }))
		require.True(t, ran, queue)
	}
}

func TestLeaseMiddleware_UnknownLeaseFailsTheAttempt(t *testing.T) {
	leases := newMemLeases()
	leases.acquireOK = false
	err := testLeaseMiddleware(leases).Work(t.Context(), &rivertype.JobRow{Queue: queueCorrelate}, func(context.Context) error {
		t.Fatal("ran without knowing whether another process holds the lane")
		return nil
	})
	require.ErrorContains(t, err, "pg down")
	var snooze *river.JobSnoozeError
	require.False(t, errors.As(err, &snooze), "an unreadable lease is an error, not a busy lane")
}

// A holder whose lease another process took over (it lapsed while the holder
// was partitioned) stops at once.
func TestLeaseMiddleware_LostLeaseStopsTheJob(t *testing.T) {
	leases := newMemLeases()
	err := testLeaseMiddleware(leases).Work(t.Context(), &rivertype.JobRow{ID: 1, Queue: queueCorrelate}, func(ctx context.Context) error {
		leases.steal(queueCorrelate)
		<-ctx.Done()
		require.ErrorIs(t, context.Cause(ctx), errLaneLeaseLost)
		return ctx.Err()
	})
	require.ErrorIs(t, err, errLaneLeaseLost)
}

// The lease is renewed while the job runs, so a long job keeps its lane.
func TestLeaseMiddleware_RenewsWhileWorking(t *testing.T) {
	leases := newMemLeases()
	mw := testLeaseMiddleware(leases)
	require.NoError(t, mw.Work(t.Context(), &rivertype.JobRow{ID: 1, Queue: queueCorrelate}, func(ctx context.Context) error {
		select {
		case <-time.After(3 * mw.ttl):
			return nil
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}))
	leases.mu.Lock()
	defer leases.mu.Unlock()
	require.GreaterOrEqual(t, leases.renews, 5)
}

// A database blip shorter than the lease does not stop the job; renewals that
// keep failing stop it before the lease can lapse.
func TestLeaseMiddleware_FailingRenewalsStopBeforeTheLeaseLapses(t *testing.T) {
	leases := newMemLeases()
	leases.renewErr = errors.New("pg down")
	mw := testLeaseMiddleware(leases)
	start := time.Now()
	err := mw.Work(t.Context(), &rivertype.JobRow{ID: 1, Queue: queueCorrelate}, func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	require.ErrorIs(t, err, errLaneLeaseLost)
	require.GreaterOrEqual(t, time.Since(start), mw.ttl-mw.renewEvery, "early failures are retried")
	require.Less(t, time.Since(start), 10*mw.ttl, "and stopped once the lease may lapse")
}
