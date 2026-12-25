package jobs

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/worklimit"
)

// The job's River timeout firing while the write phase runs must not end the
// write: that is how a whole collected sweep was thrown away at the load-set
// marker, every sweep.
func TestWriteWindow_OutlivesTheJobTimeout(t *testing.T) {
	job, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	opened := time.Now()
	wctx, window := openWriteWindow(job, opened)
	defer window.close()
	<-job.Done()
	time.Sleep(10 * time.Millisecond) // let the AfterFunc run
	require.NoError(t, wctx.Err(), "the job timeout ended the write")
	deadline, ok := wctx.Deadline()
	require.True(t, ok)
	assert.False(t, deadline.Before(opened.Add(syncWriteReserve)), "the write window is at least the reserve")
}

// The window runs to the job deadline when that is later than the reserve.
func TestWriteWindow_KeepsALaterJobDeadline(t *testing.T) {
	now := time.Now()
	job, cancel := context.WithDeadline(t.Context(), now.Add(2*syncWriteReserve))
	defer cancel()
	wctx, window := openWriteWindow(job, now)
	defer window.close()
	deadline, _ := wctx.Deadline()
	assert.Equal(t, now.Add(2*syncWriteReserve), deadline)
}

// A rescued job would sync the connector twice at once: the window never
// runs past the hard stop.
func TestWriteWindow_NeverPassesTheHardStop(t *testing.T) {
	now := time.Now()
	stop := now.Add(time.Minute)
	wctx, window := openWriteWindow(withHardStop(t.Context(), stop), now)
	defer window.close()
	deadline, _ := wctx.Deadline()
	assert.Equal(t, stop, deadline)
}

// Memory pressure still ends the write: worklimit cancels the lease to free
// memory, and a write that ignored it would hold the memory it was asked to
// give back. The write's context carries the deferral as its cause.
func TestWriteWindow_EndsOnAMemoryPressureDeferral(t *testing.T) {
	job, cancel := context.WithCancelCause(t.Context())
	wctx, window := openWriteWindow(job, time.Now())
	defer window.close()
	cancel(fmt.Errorf("%w: %w: memory pressure", worklimit.ErrDeferred, worklimit.ErrNoHeadroom))
	select {
	case <-wctx.Done():
	case <-time.After(time.Second):
		t.Fatal("a memory-pressure cancel did not reach the write")
	}
	require.ErrorIs(t, syncDeferral(wctx, context.Canceled), worklimit.ErrDeferred)
}

// The window hears of the lease's cancellation asynchronously; a deferral the
// sync asks about right after the lease was cancelled is still a deferral, so
// the connector never records it as a success
// (TestCapacityCancellationAfterSyncWritesDoesNotAdvanceSuccess).
func TestSyncDeferral_SeesTheLeaseBeforeTheWindowDoes(t *testing.T) {
	for _, tc := range []struct {
		name string
		wrap func(context.Context) context.Context
	}{
		{"with a cancel source", withCancelSource},
		{"a direct call", func(ctx context.Context) context.Context { return ctx }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lease, cancel := context.WithCancelCause(t.Context())
			wctx, window := openWriteWindow(tc.wrap(lease), time.Now())
			defer window.close()
			cancel(fmt.Errorf("%w: memory pressure", worklimit.ErrDeferred))
			require.ErrorIs(t, syncDeferral(wctx, nil), worklimit.ErrDeferred)
		})
	}
	wctx, window := openWriteWindow(t.Context(), time.Now())
	defer window.close()
	require.NoError(t, syncDeferral(wctx, nil), "no deferral, no deferral")
}

// The order the job meets them in production: River's timeout fires first,
// and a worker shutdown or a memory-pressure deferral cancels the lease after.
// The window follows the lease (withCancelSource), so a cancel that comes after
// the timeout still ends the write.
func TestWriteWindow_FollowsTheLeaseAfterTheTimeout(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cause error
	}{
		{"memory-pressure deferral", fmt.Errorf("%w: %w: memory pressure", worklimit.ErrDeferred, worklimit.ErrNoHeadroom)},
		{"worker shutdown", context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lease, cancelLease := context.WithCancelCause(t.Context())
			job, cancelJob := context.WithTimeout(withCancelSource(lease), 5*time.Millisecond)
			defer cancelJob()
			wctx, window := openWriteWindow(job, time.Now())
			defer window.close()
			<-job.Done()
			time.Sleep(5 * time.Millisecond)
			require.NoError(t, wctx.Err(), "the timeout alone ended the write")
			cancelLease(tc.cause)
			select {
			case <-wctx.Done():
			case <-time.After(time.Second):
				t.Fatal("a cancel after the timeout did not reach the write")
			}
			require.ErrorIs(t, context.Cause(wctx), tc.cause)
		})
	}
}

// The worker shutting down ends the write too, so a deploy is not held up by
// a write window.
func TestWriteWindow_EndsOnShutdown(t *testing.T) {
	process, stopProcess := context.WithCancel(t.Context())
	job, cancel := context.WithCancel(WithShutdownSignal(process))
	defer cancel()
	wctx, window := openWriteWindow(job, time.Now())
	defer window.close()
	stopProcess()
	cancel()
	select {
	case <-wctx.Done():
	case <-time.After(time.Second):
		t.Fatal("a shutdown did not reach the write")
	}
	require.ErrorIs(t, interruptedOutcome(wctx, fmt.Errorf("Begin: %w", context.Canceled)), connector.ErrSyncInterrupted)
}

// A failed write names what ended it: "load-set marker: Begin: context
// canceled" told nobody whether to add memory, time or budget.
func TestWriteWindow_NamesWhatEndedAWrite(t *testing.T) {
	t.Run("the job's hard stop", func(t *testing.T) {
		now := time.Now()
		wctx, window := openWriteWindow(withHardStop(t.Context(), now.Add(10*time.Millisecond)), now)
		defer window.close()
		<-wctx.Done()
		err := window.name(wctx, fmt.Errorf("load-set marker: Begin: %w", wctx.Err()))
		require.ErrorIs(t, err, errSyncHardStop)
		assert.Contains(t, err.Error(), "hard stop")
		assert.Contains(t, err.Error(), "load-set marker")
	})
	t.Run("the write window ran out", func(t *testing.T) {
		_, window := openWriteWindow(t.Context(), time.Now())
		defer window.close()
		ended, cancel := context.WithCancelCause(t.Context())
		cancel(fmt.Errorf("%w (10m0s)", errSyncWriteWindow))
		err := window.name(ended, fmt.Errorf("load-set marker: Begin: %w", context.DeadlineExceeded))
		require.ErrorIs(t, err, errSyncWriteWindow)
		assert.Contains(t, err.Error(), "reserved window")
	})
	t.Run("the job timeout", func(t *testing.T) {
		job, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		wctx, window := openWriteWindow(job, time.Now())
		defer window.close()
		<-job.Done()
		err := window.name(wctx, fmt.Errorf("Collect: %w", context.DeadlineExceeded))
		require.ErrorIs(t, err, errSyncJobTimeout)
		assert.Contains(t, err.Error(), syncJobTimeout.String())
	})
	t.Run("a collection budget overrun keeps its own name", func(t *testing.T) {
		wctx, window := openWriteWindow(t.Context(), time.Now())
		defer window.close()
		in := fmt.Errorf("%w (20m0s): %w", errCollectionBudget, context.DeadlineExceeded)
		assert.Equal(t, in, window.name(wctx, in))
	})
	t.Run("a real failure is left alone", func(t *testing.T) {
		wctx, window := openWriteWindow(t.Context(), time.Now())
		defer window.close()
		in := errors.New("AccessDenied")
		assert.Equal(t, in, window.name(wctx, in))
	})
}

// A deferral is the capacity middleware's to snooze, not a sync outcome: it is
// recorded neither as a success nor as a connector error.
func TestRecordSync_ADeferralRecordsNothing(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(fmt.Errorf("%w: %w: memory pressure", worklimit.ErrDeferred, worklimit.ErrNoHeadroom))
	rec := &countingSyncRecorder{}
	require.NoError(t, recordSync(ctx, rec, "conn", fmt.Errorf("load-set marker: Begin: %w", context.Canceled), false, false))
	require.NoError(t, recordSync(t.Context(), rec, "conn", fmt.Errorf("ByIDs: %w", worklimit.ErrDeferred), false, false))
	assert.Zero(t, rec.calls, "a deferral was recorded on the connector")
	require.NoError(t, recordSync(t.Context(), rec, "conn", errors.New("AccessDenied"), false, false))
	assert.Equal(t, 1, rec.calls)
}

func TestDeferredSync_IsSnoozedByTheCapacityMiddleware(t *testing.T) {
	err := deferredSync(t.Context(), "conn", fmt.Errorf("%w: memory pressure", worklimit.ErrDeferred))
	require.ErrorIs(t, err, worklimit.ErrDeferred)
}

// A collector that kept going long past its deadline is named in the note.
func TestOverrunNote(t *testing.T) {
	assert.Empty(t, overrunNote(t.Context(), 30*time.Second))
	assert.Equal(t, "; the collector stopped 7m0s after that budget ran out", overrunNote(t.Context(), 7*time.Minute))
}

// Admission leaves a sync that runs to its River timeout its write window
// before the hard stop.
func TestSyncExecutionBudgetCoversTheWriteWindow(t *testing.T) {
	reg := capacityJobKinds[SyncConnectorArgs{}.Kind()]
	assert.Equal(t, syncJobTimeout+syncWriteReserve, reg.executionTimeout)
	assert.Equal(t, syncJobTimeout, reg.timeout)
}

type countingSyncRecorder struct{ calls int }

func (c *countingSyncRecorder) RecordSyncNoted(context.Context, string, error, string, time.Time, bool, bool, connector.PartialCause) error {
	c.calls++
	return nil
}
