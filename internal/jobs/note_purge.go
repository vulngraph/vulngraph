package jobs

import (
	"context"
	"fmt"
	"time"

	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// notePurgeInterval: reads already skip expired notes, so the purge only keeps
// the table bounded; daily is plenty.
const notePurgeInterval = 24 * time.Hour

// NotePurgeArgs deletes expired notes.
type NotePurgeArgs struct{}

func (NotePurgeArgs) Kind() string { return "note_purge" }

// InsertOpts: the feeds lane carries the other light daily ticks; this is one
// Postgres DELETE. MaxAttempts 2 — the next daily tick is the real retry.
func (NotePurgeArgs) InsertOpts() river.InsertOpts {
	return periodicSingletonOpts(queueFeeds, 2)
}

// NotePurger deletes expired notes and reports how many. *note.Service
// implements it.
type NotePurger interface {
	PurgeExpired(ctx context.Context) (int64, error)
}

// NotePurgeWorker runs the purge. Idempotent: a second run finds nothing to
// delete, so RunOnStart is safe on a worker that restarts often.
type NotePurgeWorker struct {
	river.WorkerDefaults[NotePurgeArgs]
	notes NotePurger
}

func (w *NotePurgeWorker) Timeout(_ *river.Job[NotePurgeArgs]) time.Duration {
	return 2 * time.Minute
}

func (w *NotePurgeWorker) Work(ctx context.Context, _ *river.Job[NotePurgeArgs]) error {
	if w.notes == nil {
		return nil
	}
	n, err := w.notes.PurgeExpired(ctx)
	if err != nil {
		return fmt.Errorf("note_purge: %w", err)
	}
	if n > 0 {
		log.FromContext(ctx).Info().Int64("purged", n).Msg("expired notes purged")
	}
	return nil
}
