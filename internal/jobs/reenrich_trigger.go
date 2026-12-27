package jobs

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// reenrichTriggerInterval is how often the control lane re-checks that the
// corpus has had a full pass for the deployed LogicVersion. A pass that ends
// without converging (its round, skip or restart budget ran out), or whose
// completion was not recorded, otherwise waits for the next worker boot,
// which on a stable deploy can be days.
const reenrichTriggerInterval = 6 * time.Hour

// reenrichMaxRetriggers caps the restarts per LogicVersion. A pass that has
// not converged after this many is not converging; retrying it every 6 hours
// forever would only re-admit the same failing findings.
const reenrichMaxRetriggers = 4

// ReenrichTriggerArgs re-checks a version's pass between boots (see
// ReenrichTriggerWorker).
type ReenrichTriggerArgs struct{}

func (ReenrichTriggerArgs) Kind() string { return "reenrich_trigger" }

// InsertOpts puts the check on the reenrich lane, with the rounds it may start.
func (ReenrichTriggerArgs) InsertOpts() river.InsertOpts {
	opts := periodicSingletonOpts(queueReenrich, 1)
	opts.UniqueOpts.ByArgs = true
	return opts
}

// reenrichStarter reports whether a pass is queued or running, and starts a
// pass's first round when none is, reporting whether it did.
// pgReenrichStarter implements it.
type reenrichStarter interface {
	active(ctx context.Context) (bool, error)
	start(ctx context.Context, first ReenrichAllArgs) (bool, error)
}

// activeReenrichPass is insertReenrichIfIdle's own check.
const activeReenrichPass = `SELECT EXISTS (
    SELECT 1 FROM river_job
    WHERE kind = 'reenrich_all'
      AND state IN ('available', 'pending', 'running', 'retryable', 'scheduled')
)`

// pgReenrichStarter inserts with the boot trigger's own statement
// (insertReenrichIfIdle).
type pgReenrichStarter struct{ pool *pgxpool.Pool }

func (s pgReenrichStarter) active(ctx context.Context) (bool, error) {
	var running bool
	if err := s.pool.QueryRow(ctx, activeReenrichPass).Scan(&running); err != nil {
		return false, fmt.Errorf("active: %w", err)
	}
	return running, nil
}

func (s pgReenrichStarter) start(ctx context.Context, first ReenrichAllArgs) (bool, error) {
	args, err := json.Marshal(first)
	if err != nil {
		return false, fmt.Errorf("start: %w", err)
	}
	tag, err := s.pool.Exec(ctx, insertReenrichIfIdle, string(args))
	if err != nil {
		return false, fmt.Errorf("start: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// ReenrichTriggerWorker finishes what a version's pass left. The boot trigger
// starts the whole-corpus pass; this never does, so a pass that cannot
// converge is never re-walked over the whole corpus every 6 hours:
//   - no pass needed (the version's pass is recorded complete): nothing;
//   - no finding left on an older version: the pass converged but was not
//     recorded, so it is recorded;
//   - findings still on an older version: a stale walk over only those, at
//     most reenrichMaxRetriggers times per version, then a warning and no
//     more retries until the next version.
type ReenrichTriggerWorker struct {
	river.WorkerDefaults[ReenrichTriggerArgs]
	cache   fullPassMarker
	starter reenrichStarter
	// clock is injectable so tests can pin the walk's cutoff. Nil is time.Now.
	clock func() time.Time
}

func newReenrichTriggerWorker(pool *pgxpool.Pool, cache fullPassMarker) *ReenrichTriggerWorker {
	return &ReenrichTriggerWorker{cache: cache, starter: pgReenrichStarter{pool: pool}}
}

func (w *ReenrichTriggerWorker) Work(ctx context.Context, _ *river.Job[ReenrichTriggerArgs]) error {
	if w.cache == nil || w.starter == nil {
		return nil // no pass wired in this process
	}
	logger := log.FromContext(ctx)
	needed, _, err := w.cache.FullPassNeeded(ctx)
	if err != nil {
		return fmt.Errorf("ReenrichTriggerWorker: %w", err)
	}
	if !needed {
		return nil
	}
	stale, err := w.cache.StaleLogic(ctx)
	if err != nil {
		// Unknown is not converged: retry later, record nothing.
		return fmt.Errorf("ReenrichTriggerWorker: %w", err)
	}
	// A backfill still due is not converged either: the restarted walk finds
	// no re-score and moves on to the backfill.
	pending, err := w.cache.PendingBackfill(ctx)
	if err != nil {
		return fmt.Errorf("ReenrichTriggerWorker: %w", err)
	}
	stale += pending
	if stale == 0 {
		if err := w.cache.MarkFullPassComplete(ctx); err != nil {
			return fmt.Errorf("ReenrichTriggerWorker: %w", err)
		}
		logger.Info().Str("logic_version", enrichcache.Signature()).
			Msg("reenrich: no finding is on an older logic version; pass recorded complete")
		return nil
	}
	running, err := w.starter.active(ctx)
	if err != nil {
		return fmt.Errorf("ReenrichTriggerWorker: %w", err)
	}
	if running {
		return nil // the running pass owns convergence
	}
	// Counted before starting, so a count that cannot be recorded starts
	// nothing: an uncounted restart could repeat without bound.
	n, err := w.cache.RecordRetrigger(ctx)
	if err != nil {
		return fmt.Errorf("ReenrichTriggerWorker: %w", err)
	}
	if n > reenrichMaxRetriggers {
		logger.Warn().Int("stale", stale).Int("retriggers", n).Int("cap", reenrichMaxRetriggers).
			Str("logic_version", enrichcache.Signature()).
			Msg("reenrich: findings still on an older logic version after every restart — corpus NOT fully reprocessed; the backstop (ENRICH_MAX_AGE) re-scores them")
		return nil
	}
	now := time.Now
	if w.clock != nil {
		now = w.clock
	}
	first := ReenrichAllArgs{Version: enrichcache.Signature(), Cutoff: now().Unix(), Corpus: true, StaleWalk: true}
	if _, err := w.starter.start(ctx, first); err != nil {
		return fmt.Errorf("ReenrichTriggerWorker: %w", err)
	}
	logger.Warn().Int("stale", stale).Int("retriggers", n).Str("logic_version", enrichcache.Signature()).
		Msg("reenrich: the pass ended with findings on an older logic version; walking only those")
	return nil
}
