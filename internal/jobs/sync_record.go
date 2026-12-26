// Sync outcome recording and connector fingerprint helpers: persisting
// RecordSync on a context detached from the job's own (possibly expired) ctx,
// the cleanNoOp backoff-streak gate, and the asset/checks fingerprint
// combine/split used by the sync short-circuit and the check-registry
// backfill. Kept out of sync.go to stay under the file-length ceiling.
package jobs

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/app/connector"
)

// recordSyncTimeout bounds the failure-recording write with its own fresh
// deadline (context.WithoutCancel + this timeout), never the job's own ctx.
// RecordSync's whole job is to persist THAT a sync failed — the dominant
// failure mode is exactly a context-deadline error from Collect/Ingest/
// RecordObserved, and handing that same expired ctx to the write would make
// it fail too, silently, every time, leaving sync_error empty and
// last_synced_at frozen while the connector keeps failing invisibly.
const recordSyncTimeout = 5 * time.Second

// syncRecorder is the one method recordSync needs — narrowed rather than
// *connector.Service so a unit test can supply a trivial fake without
// implementing connector.Repo's full (unexported-return-type) interface.
type syncRecorder interface {
	RecordSyncNoted(ctx context.Context, id string, runErr error, note string, at time.Time, cleanNoOp, partial bool, cause connector.PartialCause) error
}

// recordSync persists a sync outcome on a context detached from the job's own
// (possibly already-expired) ctx — see recordSyncTimeout. cleanNoOp feeds the
// connector's backoff streak (connector.Connector.SyncStreak) — see
// cleanNoOp's own doc for what qualifies. partial feeds
// connector.Connector.PartialStreak, independent of cleanNoOp/runErr: a
// Partial sync still has runErr == nil, so without this the connector's only
// automated health signal (LastSuccessAt) never sees that a phase kept
// getting skipped.
func recordSync(ctx context.Context, connectors syncRecorder, id string, runErr error, cleanNoOp, partial bool) error {
	return recordSyncNoted(ctx, connectors, id, runErr, "", cleanNoOp, partial, "")
}

// syncNote is the connector's note for a sync that succeeded partially: why the
// collection deadline cut it short, then what the collector says it could not
// read, then what the sync itself could not read (more: the CIEM organization
// evidence). Empty when none applies.
func syncNote(budgetNote string, reasons []string, more ...string) string {
	var parts []string
	if budgetNote != "" {
		parts = append(parts, budgetNote)
	}
	parts = append(parts, reasons...)
	for _, m := range more {
		if m != "" {
			parts = append(parts, m)
		}
	}
	return strings.Join(parts, "; ")
}

// recordSyncNoted is recordSync with the reason a successful sync was partial,
// and whether a budget alone explains it (syncPartialCause).
// A worker-capacity deferral is not an outcome (syncDeferral) and records
// nothing: the connector keeps what its last finished sync recorded.
func recordSyncNoted(ctx context.Context, connectors syncRecorder, id string, runErr error, note string, cleanNoOp, partial bool, cause connector.PartialCause) error {
	if syncDeferral(ctx, runErr) != nil {
		return nil
	}
	runErr = interruptedOutcome(ctx, syncOutcome(ctx, runErr))
	cleanNoOp = cleanNoOp && runErr == nil
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordSyncTimeout)
	defer cancel()
	return connectors.RecordSyncNoted(writeCtx, id, runErr, note, time.Now(), cleanNoOp, partial, cause)
}

// Best-effort tail work can observe cancellation after mandatory writes have
// succeeded. That is a retryable incomplete run, not a successful observation.
func syncOutcome(ctx context.Context, runErr error) error {
	if runErr != nil {
		return runErr
	}
	return context.Cause(ctx)
}

// shutdownKey holds the worker process's shutdown channel (WithShutdownSignal).
type shutdownKey struct{}

// WithShutdownSignal records ctx's own Done channel as the process shutdown
// signal for every job context River derives from it. River detaches the job
// contexts from the start context (SoftStopTimeout) but keeps its values, so a
// job can tell the worker's own shutdown from any other cancellation.
func WithShutdownSignal(ctx context.Context) context.Context {
	return context.WithValue(ctx, shutdownKey{}, ctx.Done())
}

// shuttingDown reports whether the worker process has begun shutting down.
func shuttingDown(ctx context.Context) bool {
	done, _ := ctx.Value(shutdownKey{}).(<-chan struct{})
	if done == nil {
		return false
	}
	select {
	case <-done:
		return true
	default:
		return false
	}
}

// interruptedOutcome marks a failed sync whose job context was cancelled
// because the worker is shutting down (a deploy, a restart) as interrupted: the
// connector reads "interrupted, retrying", not a failed sync, and its last
// success does not move. Only a cancellation qualifies, and only one that is
// the whole failure (onlyCanceled): a deadline, or a real failure joined with
// the cancellation, stays an error, as does any failure while the process is
// up. River cancels a job on stop with a cause (its "stop initiated"), and a
// driver that returns context.Cause leaves that cause as the leaf, not
// context.Canceled, so the context's own cause counts as the cancellation too.
func interruptedOutcome(ctx context.Context, runErr error) error {
	if runErr == nil || !errors.Is(ctx.Err(), context.Canceled) || !shuttingDown(ctx) || !onlyCanceled(runErr, context.Cause(ctx)) {
		return runErr
	}
	return fmt.Errorf("%w: %w", connector.ErrSyncInterrupted, runErr)
}

// interruptedSnooze is the River result for a sync the worker's own shutdown
// cut off (interruptedOutcome): a snooze, so a deploy or a Spot reclaim does
// not spend one of its attempts, and the job runs again as soon as a worker
// fetches it. Nil for any other outcome. recordSyncNoted has already recorded
// the sync as interrupted, never as a success.
func interruptedSnooze(ctx context.Context, runErr error) error {
	if !errors.Is(interruptedOutcome(ctx, runErr), connector.ErrSyncInterrupted) {
		return nil
	}
	return river.JobSnooze(0)
}

// onlyCanceled reports whether every branch of err's tree ends in
// context.Canceled or in cause, the cancelled context's cause: a wrapped
// cancellation does, an errors.Join (or a multi-%w) of a cancellation and a
// real failure does not.
func onlyCanceled(err, cause error) bool {
	for err != nil {
		if multi, ok := err.(interface{ Unwrap() []error }); ok {
			branches := multi.Unwrap()
			for _, b := range branches {
				if !onlyCanceled(b, cause) {
					return false
				}
			}
			return len(branches) > 0
		}
		next := errors.Unwrap(err)
		if next == nil {
			return errors.Is(err, context.Canceled) || (cause != nil && errors.Is(err, cause))
		}
		err = next
	}
	return false
}

// cleanNoOp reports whether a sync qualifies to advance the connector's
// backoff streak: the collection succeeded, matched the stored fingerprint
// (skipped == true, the sync short-circuit), and was neither Partial (some
// collector call failed/skipped this sweep — a fingerprint match from a
// half-collected sweep is not a trustworthy "nothing changed" signal) nor a
// pending check-registry backfill (skipped can only be true when
// needBackfill is false already, but this is stated explicitly rather than
// relied on implicitly, so a future change to that invariant fails a test
// here instead of silently over-extending the backoff).
func cleanNoOp(runErr error, skipped, partial, needBackfill bool) bool {
	return runErr == nil && skipped && !partial && !needBackfill
}

// backfilledChecksFP is the check-registry fingerprint to store after a sweep.
// A sweep cut off by its collection deadline ran the new checks only on the
// assets it read, so it keeps the stored one: the backfill stays pending until a
// sweep that read everything runs it on all. Any other partial sweep (a role
// missing one permission is partial on every sweep) must still complete it.
func backfilledChecksFP(stored, current string, budgetCut bool) string {
	if budgetCut {
		return stored
	}
	return current
}

// recheckedDay is the UTC day to store as "time-dependent checks ran on every
// asset". A sweep cut off by its collection deadline ran them only on the
// assets it read, so it keeps the stored day and the next sweep re-checks
// again. A sweep that is partial for another reason still advances it.
func recheckedDay(stored, today string, budgetCut bool) string {
	if budgetCut {
		return stored
	}
	return today
}

// checksFPSep separates the asset fingerprint from the check-registry
// fingerprint inside the stored connector sync_fingerprint. Storing the check
// identity per connector (not in worker memory) is what makes the new-check
// backfill fire exactly once per connector per check deployment.
const checksFPSep = "|checks:"

// clockDaySep separates the check-registry fingerprint from the UTC day the
// connector's time-dependent checks were last evaluated on every asset (see
// recheckTimeDependent). Per connector, for the same reason as checksFPSep.
const clockDaySep = "|day:"

// syncFingerprint is the stored sync_fingerprint, parsed.
type syncFingerprint struct {
	assetFP  string // asset content fingerprint: the short-circuit key
	checksFP string // check-registry fingerprint: a mismatch forces a backfill
	day      string // UTC day time-dependent checks last ran on every asset
}

// combineSyncFingerprint builds the stored fingerprint. An empty asset
// fingerprint stays empty — it means "never short-circuit", and must keep
// meaning that.
func combineSyncFingerprint(fp syncFingerprint) string {
	if fp.assetFP == "" {
		return ""
	}
	return fp.assetFP + checksFPSep + fp.checksFP + clockDaySep + fp.day
}

// splitSyncFingerprint parses a stored fingerprint. Fingerprints written
// before the checks suffix existed split with an empty checks part, which
// mismatches any live registry and forces exactly one backfill sweep per
// connector; ones written before the day suffix split with an empty day, which
// makes the time-dependent re-check due on the next sweep.
func splitSyncFingerprint(stored string) syncFingerprint {
	var fp syncFingerprint
	if i := strings.LastIndex(stored, clockDaySep); i >= 0 {
		stored, fp.day = stored[:i], stored[i+len(clockDaySep):]
	}
	if i := strings.LastIndex(stored, checksFPSep); i >= 0 {
		fp.assetFP, fp.checksFP = stored[:i], stored[i+len(checksFPSep):]
		return fp
	}
	fp.assetFP = stored
	return fp
}

// clockDay is the UTC calendar day of t, the granularity the time-dependent
// checks change at (an end-of-life date passes at a day boundary).
func clockDay(t time.Time) string { return t.UTC().Format(time.DateOnly) }
