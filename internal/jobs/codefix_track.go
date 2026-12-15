package jobs

import (
	"context"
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
	Track(ctx context.Context, limit int) (codefix.TrackResult, error)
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
	res, err := w.tracker.Track(ctx, codefix.MaxTrackPerRun)
	if err != nil {
		return fmt.Errorf("code_fix_track: %w", err)
	}
	log.FromContext(ctx).Info().
		Int("polled", res.Polled).Int("merged", res.Merged).Int("fixed", res.Fixed).Int("flagged", res.Flagged).Int("unread", res.Unread).Int("refused", res.Refused).
		Msg("code-fix pull requests tracked")
	return nil
}
