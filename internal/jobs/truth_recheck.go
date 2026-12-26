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
	// queueTruths is the truth-case re-check's own lane (ADR 114): a run can
	// take most of its interval, and must not hold up the claim recheck or
	// the code-fix tracking on the claims lane.
	queueTruths = "truths"
	// truthsWorkers: one re-check at a time; a second would repeat the reads.
	truthsWorkers = 1
	// truthRecheckInterval is how often every truth case is re-checked.
	truthRecheckInterval = 30 * time.Minute
	// truthDeploySnooze is how long an after-deploy run waits for the boot
	// correlate sweep before it looks again, and truthDeployWait how long it
	// waits in all before it runs without recording the version.
	truthDeploySnooze = 5 * time.Minute
	truthDeployWait   = 2 * time.Hour
)

// TruthRecheckArgs re-runs every truth case's probe and records the results.
// AfterDeploy marks the run a boot enqueued for a new binary version.
type TruthRecheckArgs struct {
	AfterDeploy bool `json:"after_deploy,omitempty"`
}

func (TruthRecheckArgs) Kind() string { return "truth_case_recheck" }

// InsertOpts: a singleton on its own lane, which has its own entry in
// queueWorkerCounts. One attempt: recording a run is idempotent and the next
// tick is the retry, so a failing run never sits retryable behind the lane.
//
// Unique by args too: a snoozed after-deploy run (AfterDeploy true) waits for
// the boot correlate and must not keep the 30-minute periodic run (args {})
// from being inserted meanwhile. Each form is still one at a time.
func (TruthRecheckArgs) InsertOpts() river.InsertOpts {
	opts := periodicSingletonOpts(queueTruths, 1)
	opts.UniqueOpts.ByArgs = true
	return opts
}

// TruthRechecker re-checks the truth cases. *correctness.Service implements it.
type TruthRechecker interface {
	RecheckAll(ctx context.Context) (correctness.Summary, error)
	CheckedVersion(ctx context.Context) (string, error)
	MarkVersionChecked(ctx context.Context, version string) error
}

// SweepClock says when the latest full correlation sweep completed.
// *asset.Service implements it.
type SweepClock interface {
	LastFullSweepAt(ctx context.Context) (time.Time, error)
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
	sweeps    SweepClock     // nil: no run counts as after the deploy's correlation
	version   string         // the binary version an after-deploy run records
	bootAt    time.Time      // when this process started
	metrics   TruthCaseObserver
}

func NewTruthRecheckWorker(r TruthRechecker, sweeps SweepClock, version string, m TruthCaseObserver) *TruthRecheckWorker {
	return &TruthRecheckWorker{rechecker: r, sweeps: sweeps, version: version, bootAt: time.Now(), metrics: m}
}

// Timeout: the run starts probes for 20 minutes (correctness' budget), each
// under its own 30-second bound, and records each as it completes.
func (w *TruthRecheckWorker) Timeout(_ *river.Job[TruthRecheckArgs]) time.Duration {
	return 25 * time.Minute
}

func (w *TruthRecheckWorker) Work(ctx context.Context, job *river.Job[TruthRecheckArgs]) error {
	if w.rechecker == nil {
		return nil
	}
	// A deploy is pending while no run has recorded this version. It is
	// recorded only by a complete run that read after a full correlation
	// sweep this process saw finish, so a run before the boot correlate
	// never counts as the after-deploy check.
	checked, err := w.rechecker.CheckedVersion(ctx)
	deployPending := err != nil || checked != w.version
	correlated := false
	if deployPending && w.sweeps != nil {
		at, err := w.sweeps.LastFullSweepAt(ctx)
		correlated = err == nil && at.After(w.bootAt)
	}
	if deployPending && !correlated && job.Args.AfterDeploy && time.Since(w.bootAt) < truthDeployWait {
		return river.JobSnooze(truthDeploySnooze)
	}
	sum, err := w.rechecker.RecheckAll(ctx)
	if err != nil {
		// The gauge keeps the last complete run: a partial one would understate fail.
		return fmt.Errorf("truth_case_recheck: %w", err)
	}
	if w.metrics != nil {
		w.metrics.ObserveTruthCases(sum.Pass, sum.Fail, sum.Unknown)
	}
	marked := false
	if deployPending && correlated && sum.Skipped == 0 {
		if err := w.rechecker.MarkVersionChecked(ctx, w.version); err != nil {
			return fmt.Errorf("truth_case_recheck: %w", err)
		}
		marked = true
	}
	// Counts and case ids only: claims, evidence and observed values stay in
	// Postgres (ADR 114).
	ev := log.FromContext(ctx).Info()
	if sum.RegressedCount > 0 {
		ev = log.FromContext(ctx).Warn()
	}
	ev.Int("cases", sum.Total).Int("pass", sum.Pass).Int("fail", sum.Fail).Int("unknown", sum.Unknown).Int("skipped", sum.Skipped).
		Int("regressed", sum.RegressedCount).Strs("regressed_cases", sum.Regressed).Str("version", w.version).
		Bool("after_deploy_recorded", marked).Msg("truth cases re-checked")
	return nil
}

// EnqueueTruthRecheckOnNewVersion enqueues one after-deploy re-check when no
// run has recorded this binary version. The run waits for the boot correlate
// sweep to complete (TruthRecheckWorker.Work). A version that cannot be read
// enqueues anyway: a redundant re-check is harmless, a skipped one hides a
// regression. A lost enqueue is retried on the next boot, and the periodic run
// records the version once a sweep has completed.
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
	opts.ScheduledAt = time.Now().Add(correlateBootDelay)
	res, err := client.Insert(ctx, TruthRecheckArgs{AfterDeploy: true}, &opts)
	if err != nil {
		logger.Warn().Err(err).Msg("truth cases: the after-deploy re-check could not be enqueued; the periodic run covers it")
		return
	}
	if res.UniqueSkippedAsDuplicate {
		logger.Info().Str("to_version", version).Msg("truth cases: a re-check is already queued; it records the version once a correlation sweep has completed")
		return
	}
	logger.Info().Str("from_version", last).Str("to_version", version).Msg("truth cases: re-check after deploy scheduled")
}
