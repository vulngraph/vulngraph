// Sync write window: everything after collection (diff, load-set marker,
// upserts, findings, reconcile) runs in a window of its own, so a collection
// that ran long, or the job's River timeout, never throws away what was read.
package jobs

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/worklimit"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// errSyncWriteWindow is the cause of a write phase that ran out of its own
// reserved window.
var errSyncWriteWindow = errors.New("the sync's write phase exceeded its reserved window")

// errSyncHardStop is the cause of a write phase that reached the job's hard
// stop, the rescue deadline past which River could start the job again.
var errSyncHardStop = errors.New("the sync reached its job's hard stop (the rescue deadline)")

// errSyncJobTimeout names a sync failure the job's River timeout caused.
var errSyncJobTimeout = errors.New("the sync job's timeout ended it")

// hardStopKey holds the time a running job must have returned by, past which
// River's rescuer may start it again beside itself (capacity.go).
type hardStopKey struct{}

// withHardStop records stop as the job's hard stop. A write window never
// runs past it: a rescued job would sync the same connector twice at once.
func withHardStop(ctx context.Context, stop time.Time) context.Context {
	return context.WithValue(ctx, hardStopKey{}, stop)
}

func hardStop(ctx context.Context) (time.Time, bool) {
	stop, ok := ctx.Value(hardStopKey{}).(time.Time)
	return stop, ok
}

// cancelSourceKey holds the job's context as the capacity middleware hands it
// on, before River applies the job timeout: it is cancelled by a worker
// shutdown (River's stop) and by a memory-pressure deferral (the worklimit
// lease), and never by the timeout.
type cancelSourceKey struct{}

// withCancelSource records ctx itself as the cancellation a write window
// follows (capacity.go).
func withCancelSource(ctx context.Context) context.Context {
	return context.WithValue(ctx, cancelSourceKey{}, ctx)
}

// followedKey holds, on a write window's context, the context whose
// cancellation the window follows (openWriteWindow).
type followedKey struct{}

// writeWindow is the write phase of one sync: its context, and the job
// context it was opened from, to name what ended a failed write.
type writeWindow struct {
	job    context.Context
	length time.Duration
	stop   func() bool
	cancel context.CancelFunc
}

// openWriteWindow returns the context the write phase runs on: detached from
// the job's own deadline (River's timeout), with a deadline of its own at
// least syncWriteReserve from now, and at the job deadline when that is later.
// It still ends whenever the job is cancelled for any other reason, also after
// the timeout fired: the worker shutting down, or a memory-pressure deferral
// (worklimit cancels the lease to free memory, and that must hold for the
// write too). It follows the cancel source the capacity middleware recorded,
// which the timeout never cancels; without one (a direct call), the job
// context, ignoring its deadline. It never runs past the job's hard stop.
func openWriteWindow(ctx context.Context, now time.Time) (context.Context, *writeWindow) {
	end, cause := now.Add(syncWriteReserve), error(nil)
	if d, ok := ctx.Deadline(); ok && d.After(end) {
		end = d
	}
	if stop, ok := hardStop(ctx); ok && !stop.After(end) {
		end, cause = stop, errSyncHardStop
	}
	if cause == nil {
		cause = fmt.Errorf("%w (%s)", errSyncWriteWindow, end.Sub(now).Round(time.Second))
	}
	followed := ctx
	if source, ok := ctx.Value(cancelSourceKey{}).(context.Context); ok {
		followed = source
	}
	detached, cancelCause := context.WithCancelCause(context.WithValue(context.WithoutCancel(ctx), followedKey{}, followed))
	var stop func() bool
	if source, ok := ctx.Value(cancelSourceKey{}).(context.Context); ok {
		stop = context.AfterFunc(source, func() { cancelCause(context.Cause(source)) })
	} else {
		stop = context.AfterFunc(ctx, func() {
			c := context.Cause(ctx)
			if errors.Is(c, context.DeadlineExceeded) && !shuttingDown(ctx) {
				return // the job's own deadline: the write keeps its window
			}
			cancelCause(c)
		})
	}
	wctx, cancel := context.WithDeadlineCause(detached, end, cause)
	return wctx, &writeWindow{job: ctx, length: end.Sub(now), stop: stop, cancel: func() { cancel(); cancelCause(nil) }}
}

func (w *writeWindow) close() {
	w.stop()
	w.cancel()
}

// name returns runErr with what ended it named, when it is a context error
// with no name of its own: the write window running out, the job's hard stop,
// or the job's timeout. Anything else is returned as it came.
func (w *writeWindow) name(wctx context.Context, runErr error) error {
	if runErr == nil || !errors.Is(runErr, context.Canceled) && !errors.Is(runErr, context.DeadlineExceeded) {
		return runErr
	}
	for _, named := range []error{errSyncWriteWindow, errSyncHardStop, errCollectionBudget, errSyncJobTimeout} {
		if errors.Is(runErr, named) {
			return runErr
		}
	}
	if cause := context.Cause(wctx); errors.Is(cause, errSyncWriteWindow) || errors.Is(cause, errSyncHardStop) {
		return fmt.Errorf("%w: %w", cause, runErr)
	}
	if errors.Is(w.job.Err(), context.DeadlineExceeded) && errors.Is(context.Cause(w.job), context.DeadlineExceeded) {
		return fmt.Errorf("%w (%s): %w", errSyncJobTimeout, syncJobTimeout, runErr)
	}
	return runErr
}

// syncDeferral is the worker-capacity deferral behind a sync's end, nil when
// there is none: the memory-pressure cancellation of the job's lease, or a
// step that was itself refused admission. A deferral is not a sync outcome:
// the capacity middleware snoozes the job, which runs again when memory frees
// up, and the connector keeps the outcome its last finished sync recorded.
//
// A write window learns of the lease's cancellation asynchronously
// (context.AfterFunc), so the context the window follows is asked too: a
// deferral that fired just before this check is still a deferral, never a
// success recorded on the connector.
func syncDeferral(ctx context.Context, runErr error) error {
	if cause := context.Cause(ctx); errors.Is(cause, worklimit.ErrDeferred) {
		return cause
	}
	if followed, ok := ctx.Value(followedKey{}).(context.Context); ok {
		if cause := context.Cause(followed); errors.Is(cause, worklimit.ErrDeferred) {
			return cause
		}
	}
	if errors.Is(runErr, worklimit.ErrDeferred) {
		return runErr
	}
	return nil
}

// deferredSync logs a deferred sync and returns the error the capacity
// middleware turns into a snooze.
func deferredSync(ctx context.Context, connectorID string, deferral error) error {
	log.FromContext(ctx).Warn().Err(deferral).Str("connector_id", connectorID).
		Msg("sync deferred by worker capacity: nothing was recorded on the connector; the job runs again when memory frees up")
	return fmt.Errorf("Work: sync connector %s deferred: %w", connectorID, deferral)
}

// executionBudget is the River timeout plus the write window a collection
// that ran to that timeout still gets: admission leaves this much before the
// job's hard stop (capacity.go).
func (SyncWorker) executionBudget() time.Duration { return syncJobTimeout + syncWriteReserve }
