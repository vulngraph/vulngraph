package jobs

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/app/codefix"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// codeFixTrackInterval: a merged pull request earns its outcome from a later
// sync of the resource, so ten minutes of lag costs nothing, and a bounded run
// every ten minutes reaches every link long before MaxLinkAge.
const codeFixTrackInterval = 10 * time.Minute

// CodeFixTrackArgs polls the pull requests linked to findings (ADR 107).
type CodeFixTrackArgs struct{}

func (CodeFixTrackArgs) Kind() string { return "code_fix_track" }

// InsertOpts: a periodic singleton on the claims lane, which has its own
// entry in queueWorkerCounts. A run is a bounded number of GitHub reads and
// Postgres reads; the tracking is idempotent, so the next tick is the retry.
func (CodeFixTrackArgs) InsertOpts() river.InsertOpts {
	return periodicSingletonOpts(queueClaims, 2)
}

// CodeFixTracker polls linked pull requests. *codefix.Service implements it.
type CodeFixTracker interface {
	Discover(ctx context.Context) (codefix.DiscoverResult, error)
	Track(ctx context.Context, limit int) (codefix.TrackResult, error)
	RecordExecutorFixes(ctx context.Context) (int, error)
}

// CodeFixTrackWorker reads each linked open pull request through the
// read-only GitHub App, records a merge, and records what a merged pull request
// did once the resource has been synced again. It writes only the link rows.
type CodeFixTrackWorker struct {
	river.WorkerDefaults[CodeFixTrackArgs]
	tracker CodeFixTracker // nil: nothing to track
}

func NewCodeFixTrackWorker(tracker CodeFixTracker) *CodeFixTrackWorker {
	return &CodeFixTrackWorker{tracker: tracker}
}

func (w *CodeFixTrackWorker) Timeout(_ *river.Job[CodeFixTrackArgs]) time.Duration {
	return 8 * time.Minute
}

func (w *CodeFixTrackWorker) Work(ctx context.Context, _ *river.Job[CodeFixTrackArgs]) error {
	if w.tracker == nil {
		return nil
	}
	// Tagged pull requests are linked first, so the run polls them too. A step
	// that fails does not stop the others: each is safe to run again.
	var failed error
	disc, err := w.tracker.Discover(ctx)
	if err != nil {
		failed = errors.Join(failed, fmt.Errorf("discover: %w", err))
	}
	res, err := w.tracker.Track(ctx, codefix.MaxTrackPerRun)
	if err != nil {
		failed = errors.Join(failed, fmt.Errorf("track: %w", err))
	}
	executed, err := w.tracker.RecordExecutorFixes(ctx)
	if err != nil {
		failed = errors.Join(failed, fmt.Errorf("executor fixes: %w", err))
	}
	if failed != nil {
		return fmt.Errorf("code_fix_track: %w", failed)
	}
	log.FromContext(ctx).Info().
		Int("polled", res.Polled).Int("merged", res.Merged).Int("fixed", res.Fixed).Int("flagged", res.Flagged).Int("unread", res.Unread).Int("refused", res.Refused).
		Int("discovered", disc.Linked).Int("discover_refused", disc.Refused).Int("discover_unread", disc.Unread).Int("executor_fixes", executed).
		Msg("code-fix pull requests tracked")
	return nil
}
