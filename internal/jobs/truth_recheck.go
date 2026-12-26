package jobs

import (
	"context"
	"fmt"
	"time"

	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/app/correctness"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const (
	// truthRecheckInterval is how often every truth case is re-checked (ADR 114).
	truthRecheckInterval = 30 * time.Minute
	// truthRecheckBootDelay puts the after-deploy re-check behind the boot
	// correlate sweep, so it reads what the new code produced.
	truthRecheckBootDelay = correlateBootDelay + 10*time.Minute
)

// TruthRecheckArgs re-runs every truth case's probe and records the results.
type TruthRecheckArgs struct{}

func (TruthRecheckArgs) Kind() string { return "truth_case_recheck" }

// InsertOpts: a periodic singleton on the claims lane, which has its own entry
// in queueWorkerCounts. A run is at most correctness.MaxTruthCases bounded
// reads, and recording a run is idempotent, so the next tick is the retry.
func (TruthRecheckArgs) InsertOpts() river.InsertOpts {
	return periodicSingletonOpts(queueClaims, 2)
}

// TruthRechecker re-checks the truth cases. *correctness.Service implements it.
type TruthRechecker interface {
	RecheckAll(ctx context.Context, version string) (correctness.Summary, error)
	CheckedVersion(ctx context.Context) (string, error)
}

// TruthCaseObserver publishes a run's counts. *obs.Metrics implements it.
type TruthCaseObserver interface {
	ObserveTruthCases(pass, fail, unknown int)
}

// TruthRecheckWorker re-checks the truth cases. It writes only truth cases and
// the reports they move; it changes no score, finding or suppression.
type TruthRecheckWorker struct {
	river.WorkerDefaults[TruthRecheckArgs]
	rechecker TruthRechecker // nil: nothing to re-check
	version   string         // the binary version a run records
	metrics   TruthCaseObserver
}

func NewTruthRecheckWorker(r TruthRechecker, version string, m TruthCaseObserver) *TruthRecheckWorker {
	return &TruthRecheckWorker{rechecker: r, version: version, metrics: m}
}

// Timeout: at most correctness.MaxTruthCases probes, four at a time, each
// under its own 30-second bound, inside one interval. A run its timeout cuts
// off fails and records nothing, so no case reads as passed.
func (w *TruthRecheckWorker) Timeout(_ *river.Job[TruthRecheckArgs]) time.Duration {
	return 25 * time.Minute
}

func (w *TruthRecheckWorker) Work(ctx context.Context, _ *river.Job[TruthRecheckArgs]) error {
	if w.rechecker == nil {
		return nil
	}
	sum, err := w.rechecker.RecheckAll(ctx, w.version)
	if err != nil {
		// The gauge keeps the last complete run: a partial one would understate fail.
		return fmt.Errorf("truth_case_recheck: %w", err)
	}
	if w.metrics != nil {
		w.metrics.ObserveTruthCases(sum.Pass, sum.Fail, sum.Unknown)
	}
	// Counts and case ids only: claims, evidence and observed values stay in
	// Postgres (ADR 114).
	ev := log.FromContext(ctx).Info()
	if sum.RegressedCount > 0 {
		ev = log.FromContext(ctx).Warn()
	}
	ev.Int("cases", sum.Total).Int("pass", sum.Pass).Int("fail", sum.Fail).Int("unknown", sum.Unknown).
		Int("regressed", sum.RegressedCount).Strs("regressed_cases", sum.Regressed).Str("version", w.version).
		Msg("truth cases re-checked")
	return nil
}

// EnqueueTruthRecheckOnNewVersion enqueues one re-check when no completed run
// has recorded this binary version: the run after a deploy. It is scheduled
// behind the boot correlate sweep. A version that cannot be read enqueues
// anyway: a redundant re-check is harmless, a skipped one hides a regression.
// A lost enqueue is retried on the next boot, and the periodic covers the gap.
func EnqueueTruthRecheckOnNewVersion(ctx context.Context, client jobInserter, r TruthRechecker, version string) {
	if r == nil {
		return
	}
	logger := log.FromContext(ctx)
	last, err := r.CheckedVersion(ctx)
	if err != nil {
		logger.Warn().Err(err).Msg("truth cases: the last checked version could not be read; re-checking anyway")
	}
	if err == nil && last == version {
		return
	}
	opts := TruthRecheckArgs{}.InsertOpts()
	opts.ScheduledAt = time.Now().Add(truthRecheckBootDelay)
	if _, err := client.Insert(ctx, TruthRecheckArgs{}, &opts); err != nil {
		logger.Warn().Err(err).Msg("truth cases: the after-deploy re-check could not be enqueued; the periodic run covers it")
		return
	}
	logger.Info().Str("from_version", last).Str("to_version", version).Msg("truth cases: re-check after deploy scheduled")
}
