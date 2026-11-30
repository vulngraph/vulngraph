package finding

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// snapshotClock is a settable clock shared with the loader goroutine.
type snapshotClock struct {
	mu sync.Mutex
	at time.Time
}

func (c *snapshotClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *snapshotClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = c.at.Add(d)
}

func newSnapshots() (*summarySnapshots, *snapshotClock) {
	clock := &snapshotClock{at: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}
	return &summarySnapshots{now: clock.now}, clock
}

func countingLoad(calls *atomic.Int32, total int) func(context.Context) (Summary, error) {
	return func(context.Context) (Summary, error) {
		calls.Add(1)
		return Summary{Total: total}, nil
	}
}

func TestSummarySnapshotIsReusedWhileFresh(t *testing.T) {
	c, clock := newSnapshots()
	var calls atomic.Int32
	first, err := c.get(t.Context(), "", countingLoad(&calls, 7))
	require.NoError(t, err)
	assert.Equal(t, 7, first.Total)
	assert.Equal(t, clock.now(), first.ComputedAt)

	clock.advance(summaryFreshFor - time.Second)
	second, err := c.get(t.Context(), "", countingLoad(&calls, 99))
	require.NoError(t, err)
	assert.Equal(t, 7, second.Total, "a fresh snapshot must answer without a new scan")
	assert.EqualValues(t, 1, calls.Load())

	clock.advance(2 * time.Second)
	third, err := c.get(t.Context(), "", countingLoad(&calls, 99))
	require.NoError(t, err)
	assert.Equal(t, 99, third.Total, "an expired snapshot is replaced when the scan is quick")
	assert.Equal(t, clock.now(), third.ComputedAt)
	assert.EqualValues(t, 2, calls.Load())
}

func TestSummarySnapshotSharesOneScanBetweenCallers(t *testing.T) {
	c, _ := newSnapshots()
	var calls atomic.Int32
	release := make(chan struct{})
	load := func(context.Context) (Summary, error) {
		calls.Add(1)
		<-release
		return Summary{Total: 3}, nil
	}
	const callers = 20
	results := make(chan Summary, callers)
	for range callers {
		go func() {
			sum, err := c.get(context.Background(), "aws", load)
			if err != nil {
				sum.Total = -1
			}
			results <- sum
		}()
	}
	require.Eventually(t, func() bool { return calls.Load() == 1 }, time.Second, time.Millisecond)
	close(release)
	for range callers {
		assert.Equal(t, 3, (<-results).Total)
	}
	assert.EqualValues(t, 1, calls.Load(), "concurrent callers must not each scan the corpus")
}

func TestSummarySnapshotKeepsSourcesApart(t *testing.T) {
	c, _ := newSnapshots()
	var calls atomic.Int32
	a, err := c.get(t.Context(), "aws", countingLoad(&calls, 1))
	require.NoError(t, err)
	b, err := c.get(t.Context(), "gcp", countingLoad(&calls, 2))
	require.NoError(t, err)
	assert.Equal(t, 1, a.Total)
	assert.Equal(t, 2, b.Total)
	assert.EqualValues(t, 2, calls.Load())
}

func TestSummarySnapshotServesPreviousWhileScanIsSlow(t *testing.T) {
	c, clock := newSnapshots()
	var calls atomic.Int32
	_, err := c.get(t.Context(), "", countingLoad(&calls, 7))
	require.NoError(t, err)
	computed := clock.now()
	clock.advance(time.Minute)

	release := make(chan struct{})
	defer close(release)
	slow := func(context.Context) (Summary, error) {
		<-release
		return Summary{Total: 8}, nil
	}
	started := time.Now()
	sum, err := c.get(t.Context(), "", slow)
	require.NoError(t, err)
	assert.Equal(t, 7, sum.Total)
	assert.Equal(t, computed, sum.ComputedAt, "an older snapshot must keep its own timestamp")
	assert.GreaterOrEqual(t, time.Since(started), summaryWaitFor)
	assert.Less(t, time.Since(started), summaryWaitFor+2*time.Second)
}

func TestSummarySnapshotFailurePolicy(t *testing.T) {
	boom := errors.New("clickhouse unavailable")
	failing := func(context.Context) (Summary, error) { return Summary{}, boom }
	tests := []struct {
		name    string
		seed    bool
		age     time.Duration
		wantErr bool
	}{
		{name: "no snapshot yet", wantErr: true},
		{name: "recent snapshot survives a failed scan", seed: true, age: time.Minute},
		{name: "snapshot at the staleness limit is withheld", seed: true, age: summaryMaxStale, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, clock := newSnapshots()
			var calls atomic.Int32
			if tt.seed {
				_, err := c.get(t.Context(), "", countingLoad(&calls, 7))
				require.NoError(t, err)
			}
			clock.advance(tt.age)
			sum, err := c.get(t.Context(), "", failing)
			if tt.wantErr {
				require.ErrorIs(t, err, boom)
				assert.Zero(t, sum.Total, "a failed read must not look like an empty estate")
				assert.True(t, sum.ComputedAt.IsZero())
				return
			}
			require.NoError(t, err)
			assert.Equal(t, 7, sum.Total)
		})
	}
}

func TestSummarySnapshotFailureIsNotRetained(t *testing.T) {
	c, _ := newSnapshots()
	_, err := c.get(t.Context(), "", func(context.Context) (Summary, error) { return Summary{}, errors.New("boom") })
	require.Error(t, err)
	var calls atomic.Int32
	sum, err := c.get(t.Context(), "", countingLoad(&calls, 5))
	require.NoError(t, err)
	assert.Equal(t, 5, sum.Total)
}

func TestSummarySnapshotCallerCancellationDoesNotFailTheSharedScan(t *testing.T) {
	c, _ := newSnapshots()
	entered, release := make(chan struct{}), make(chan struct{})
	var loadErr atomic.Value
	load := func(ctx context.Context) (Summary, error) {
		close(entered)
		<-release
		if err := ctx.Err(); err != nil {
			loadErr.Store(err)
			return Summary{}, err
		}
		return Summary{Total: 4}, nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	first := make(chan error, 1)
	go func() {
		_, err := c.get(ctx, "", load)
		first <- err
	}()
	<-entered
	cancel()
	require.ErrorIs(t, <-first, context.Canceled, "with no snapshot the cancelled caller gets its own error")
	close(release)
	var calls atomic.Int32
	require.Eventually(t, func() bool {
		sum, _ := c.lookup("")
		return sum.Total == 4
	}, time.Second, time.Millisecond, "the shared scan must finish and be retained")
	assert.Nil(t, loadErr.Load())
	sum, err := c.get(t.Context(), "", countingLoad(&calls, 9))
	require.NoError(t, err)
	assert.Equal(t, 4, sum.Total)
	assert.Zero(t, calls.Load())
}

func TestSummarySnapshotPanicBecomesAnError(t *testing.T) {
	c, _ := newSnapshots()
	_, err := c.get(t.Context(), "", func(context.Context) (Summary, error) { panic("nil map") })
	require.ErrorContains(t, err, "panicked")
}

func TestSummarySnapshotSourceCountIsBounded(t *testing.T) {
	c, _ := newSnapshots()
	var calls atomic.Int32
	for i := range summarySnapshotSources {
		_, err := c.get(t.Context(), fmt.Sprintf("source-%d", i), countingLoad(&calls, i))
		require.NoError(t, err)
	}
	for range 2 {
		sum, err := c.get(t.Context(), "one-too-many", countingLoad(&calls, 42))
		require.NoError(t, err)
		assert.Equal(t, 42, sum.Total)
		assert.False(t, sum.ComputedAt.IsZero())
	}
	assert.EqualValues(t, summarySnapshotSources+2, calls.Load(), "an unretained source is read every time")
	assert.Len(t, c.entries, summarySnapshotSources)
	sum, err := c.get(t.Context(), "source-0", countingLoad(&calls, 99))
	require.NoError(t, err)
	assert.Equal(t, 0, sum.Total, "retained sources keep working at the bound")
}

func TestServiceSummaryStampsAndScopesBySourceOnly(t *testing.T) {
	repo := &fakeRepo{stored: []Finding{{ID: "a", Severity: SeverityHigh}}}
	svc := NewService(repo)
	before := time.Now()
	sum, err := svc.Summary(t.Context(), Filter{Source: "aws", Severity: SeverityHigh, Limit: 5})
	require.NoError(t, err)
	assert.Equal(t, 1, sum.Total)
	assert.Equal(t, Filter{Source: "aws"}, repo.filter)
	assert.False(t, sum.ComputedAt.Before(before))

	repo.stored = append(repo.stored, Finding{ID: "b"})
	again, err := svc.Summary(t.Context(), Filter{Source: "aws"})
	require.NoError(t, err)
	assert.Equal(t, 1, again.Total, "a second request inside the fresh window reuses the snapshot")
	assert.Equal(t, sum.ComputedAt, again.ComputedAt)
}

func TestSummarySnapshotExpiresDuringRefreshFailure(t *testing.T) {
	c, clock := newSnapshots()
	var calls atomic.Int32
	_, err := c.get(t.Context(), "", countingLoad(&calls, 1))
	require.NoError(t, err)
	clock.advance(summaryMaxStale - time.Second)
	fail := errors.New("refresh failed")
	_, err = c.get(t.Context(), "", func(context.Context) (Summary, error) { clock.advance(time.Second); return Summary{}, fail })
	require.ErrorIs(t, err, fail)
}

func TestSummarySnapshotConcurrentNewKeysRespectCapacity(t *testing.T) {
	c, _ := newSnapshots()
	for i := range summarySnapshotSources - 1 {
		c.store(fmt.Sprint(i), Summary{})
	}
	var group sync.WaitGroup
	var entered sync.WaitGroup
	entered.Add(2)
	for _, key := range []string{"first", "second"} {
		group.Go(func() {
			_, err := c.get(t.Context(), key, func(context.Context) (Summary, error) { entered.Done(); entered.Wait(); return Summary{Total: 1}, nil })
			assert.NoError(t, err)
		})
	}
	group.Wait()
	require.Len(t, c.entries, summarySnapshotSources)
}
