package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// rescueOnlyWorker teaches a client about a job kind whose queue it never
// consumes. River's leader-elected JobRescuer permanently DISCARDS any stuck
// job whose kind is missing from the leader's worker registry, and every
// queue-consuming client is electable — so a pod that doesn't know a kind can
// silently destroy another pod's jobs. Work is unreachable while this client
// doesn't consume the kind's queue (TestEveryPresetWorksEveryKindOnItsLanes).
// If that ever changes, a fetched job is handed back, not failed: an error
// would consume an attempt and discard the job at its last one, though another
// pod could run it. The snooze does not count an attempt, so the hand-back is
// capped (rescueOnlyMaxHandBacks): past it no pod has taken the job, and the
// stub fails it as a real error, which the error alarms and River's retry and
// discard see. Until then each run is counted as graph_job_runs_total
// status="rescue_only" (GraphJobRescueOnly), apart from ordinary snoozes.
//
// The cap counts only the stub's own hand-backs, never River's shared
// snoozes count: capacity admission, lane leases, page continuations and the
// workers themselves snooze healthy jobs, so a busy job can carry hundreds of
// snoozes the stub must not read as its own. The count rides in the job's
// recorded output (river.RecordOutput), which River persists on the snooze
// path with the rest of the run's metadata updates, so every pod reads the
// same count. No real worker reads a prior attempt's output, and a real run
// that records its own replaces it.
//
// It embeds the kind's REAL worker (a zero value — only its Timeout and
// NextRetry are ever called) so the rescuer applies that worker's Timeout. The
// rescuer leaves a running job alone while it is younger than its kind's
// Timeout. With a zero Timeout (WorkerDefaults), only the client-wide rescue
// age applies. Reporting each real timeout prevents a leader
// from retrying or discarding work that is still within its allowed runtime.
type rescueOnlyWorker[T river.JobArgs] struct {
	river.Worker[T]
}

// rescueOnlyHandBack is how long a job fetched by a pod that cannot work it
// waits before it is available again, to any consumer of its queue.
const rescueOnlyHandBack = time.Minute

// rescueOnlyMaxHandBacks caps the hand-backs, about an hour of them: a job no
// pod took in that time has no pod that can run it.
const rescueOnlyMaxHandBacks = 60

// rescueOnlyLogEvery logs the first hand-back and every this-many after it.
const rescueOnlyLogEvery = 10

// errRescueOnly marks a run of a kind this pod has no worker for. Wrapping a
// snooze, it is a hand-back (status rescue_only); alone, the capped failure.
var errRescueOnly = errors.New("rescueOnlyWorker: job kind is not workable on this pod")

// rescueOutput is the stub's recorded output: how many times a rescue-only
// worker has handed the job back.
type rescueOutput struct {
	HandBacks int `json:"rescue_hand_backs"`
}

func (rescueOnlyWorker[T]) Work(ctx context.Context, job *river.Job[T]) error {
	done := rescueHandBacks(job.Metadata)
	if done >= rescueOnlyMaxHandBacks {
		return fmt.Errorf("%w: %q handed back %d times and no pod took it", errRescueOnly, job.Args.Kind(), done)
	}
	next := done + 1
	logger := log.FromContext(ctx)
	if err := river.RecordOutput(ctx, rescueOutput{HandBacks: next}); err != nil {
		logger.Warn().Err(err).Str("kind", job.Args.Kind()).Int64("job_id", job.ID).
			Msg("rescueOnlyWorker: hand-back count not recorded; this hand-back does not count toward the cap")
	}
	if next == 1 || next%rescueOnlyLogEvery == 0 {
		logger.Error().Str("kind", job.Args.Kind()).Int64("job_id", job.ID).Int("hand_backs", next).
			Msg("rescueOnlyWorker: job kind is not workable on this pod; handed back for a pod that can run it")
	}
	return fmt.Errorf("%w: %w", errRescueOnly, river.JobSnooze(rescueOnlyHandBack))
}

// rescueHandBacks is the stub's own hand-back count, from the job's recorded
// output; 0 when the output is absent or another worker's. River's shared
// snoozes count is never read.
func rescueHandBacks(metadata []byte) int {
	var m struct {
		Output json.RawMessage `json:"output"`
	}
	if json.Unmarshal(metadata, &m) != nil || len(m.Output) == 0 {
		return 0
	}
	var out rescueOutput
	if json.Unmarshal(m.Output, &out) != nil {
		return 0
	}
	return out.HandBacks
}

// rescueRegistration is one kind's rescue-only fill-in. timeout is what the
// registered worker reports to the rescuer, kept so a test can pin it.
type rescueRegistration struct {
	register         func(*river.Workers) error
	timeout          time.Duration // River-visible rescue timeout
	executionTimeout time.Duration // time reserved for the real callback
	// rescueAge is a short kind's rescue age (shortRescueKinds), applied by
	// RunShortRescuer and the capacity middleware. Zero leaves River's age,
	// max(capacityRescueAfter, timeout).
	rescueAge time.Duration
}

// rescueEntry derives the kind string from the args type itself so a key can
// never point at the wrong worker; river.Worker[T] pins the real worker to the
// same args type.
func rescueEntry[T river.JobArgs](real river.Worker[T]) func() (string, rescueRegistration) {
	return func() (string, rescueRegistration) {
		var args T
		w := &rescueOnlyWorker[T]{Worker: real}
		timeout := w.Timeout(&river.Job[T]{JobRow: &rivertype.JobRow{}})
		execution := timeout
		if long, ok := real.(interface{ executionBudget() time.Duration }); ok {
			execution = long.executionBudget()
		}
		reg := rescueRegistration{
			register: func(workers *river.Workers) error { return river.AddWorkerSafely(workers, w) },
			timeout:  timeout, executionTimeout: execution,
		}
		if shortRescueKinds[args.Kind()] {
			reg.rescueAge = shortRescueAge(execution)
		}
		return args.Kind(), reg
	}
}

// rescueRegistrations covers every job kind the platform enqueues — one entry
// per Kind() method in this package. TestAllJobKindsRescuable locks the two
// sets together.
func rescueRegistrations() map[string]rescueRegistration {
	out := map[string]rescueRegistration{}
	for _, entry := range []func() (string, rescueRegistration){
		rescueEntry[SyncConnectorArgs](&SyncWorker{}),
		rescueEntry[SyncScopeArgs](&SyncScopeWorker{}),
		rescueEntry[EnqueueSyncsArgs](&EnqueueWorker{}),
		rescueEntry[EnrichArgs](&EnrichWorker{}),
		rescueEntry[enrichwork.EnrichBatchArgs](&enrichwork.Worker{}),
		rescueEntry[enrichwork.RescoreBatchArgs](&enrichwork.RescoreWorker{}),
		rescueEntry[EnrichChangesArgs](&EnrichChangesWorker{}),
		rescueEntry[EnrichSweepArgs](&EnrichSweepWorker{}),
		rescueEntry[DanglingSweepArgs](&DanglingSweepWorker{}),
		rescueEntry[InventoryRetirementArgs](&InventoryRetirementWorker{}),
		rescueEntry[DecideArgs](&RespondWorker{}),
		rescueEntry[RefreshKEVArgs](&KEVWorker{}),
		rescueEntry[RefreshOSVArgs](&OSVWorker{}),
		rescueEntry[RefreshVMVulnArgs](&VMVulnWorker{}),
		rescueEntry[RefreshBaseImagesArgs](&BaseImageWorker{}),
		rescueEntry[RefreshMalFeedArgs](&MalFeedWorker{}),
		rescueEntry[RefreshDistroAdvisoriesArgs](&DistroAdvisoryWorker{}),
		rescueEntry[RefreshEPSSArgs](&EPSSWorker{}),
		rescueEntry[RefreshSCCArgs](&SCCWorker{}),
		rescueEntry[CorrelateArgs](&CorrelateWorker{}),
		rescueEntry[EngineRebuildArgs](&EngineRebuildWorker{}),
		rescueEntry[ReenrichAllArgs](&ReenrichWorker{}),
		rescueEntry[ReenrichTriggerArgs](&ReenrichTriggerWorker{}),
		rescueEntry[DomainMonitorArgs](&DomainMonitorWorker{}),
		rescueEntry[RunSavedQueriesArgs](&SavedQueryWorker{}),
		rescueEntry[RefreshImageVulnArgs](&ImageVulnWorker{}),
		rescueEntry[AdjudicateArgs](&AdjudicateWorker{}),
		rescueEntry[DriftSweepArgs](&DriftSweepWorker{}),
		rescueEntry[DriftAnalyzeArgs](&DriftAnalyzeWorker{}),
		rescueEntry[VerifyCIRoleArgs](&VerifyCIRoleWorker{}),
		rescueEntry[OptimizeAssetsArgs](&OptimizeAssetsWorker{}),
		rescueEntry[SuppressionExpiryArgs](&SuppressionExpiryWorker{}),
		rescueEntry[StaleReasonSweepArgs](&StaleReasonSweepWorker{}),
		rescueEntry[CostCollectArgs](&CostCollectWorker{}),
		rescueEntry[NotePurgeArgs](&NotePurgeWorker{}),
		rescueEntry[NoteContextSyncArgs](&NoteContextSyncWorker{}),
		rescueEntry[NoteClaimRecheckArgs](&NoteClaimRecheckWorker{}),
		rescueEntry[CodeFixTrackArgs](&CodeFixTrackWorker{}),
		rescueEntry[TruthRecheckArgs](&TruthRecheckWorker{}),
		rescueEntry[AccountIaCRollupArgs](&AccountIaCRollupWorker{}),
		rescueEntry[RuntimeAlertArgs](&RuntimeAlertWorker{}),
		rescueEntry[RuntimeAlertSweepArgs](&RuntimeAlertSweepWorker{}),
		rescueEntry[DiscoverAWSOrgsArgs](&DiscoverAWSOrgsWorker{}),
		rescueEntry[DiskScanPlanArgs](&DiskScanPlanWorker{}),
		rescueEntry[DiskScanVolumeArgs](&DiskScanVolumeWorker{}),
		rescueEntry[DiskScanSweepArgs](&DiskScanSweepWorker{}),
	} {
		kind, reg := entry()
		out[kind] = reg
	}
	return out
}

// addRescueOnlyWorkers fills workers with rescue-only registrations for every
// job kind not already registered for real. AddWorkerSafely errors only on a
// duplicate kind, which is exactly the skip we want.
//
// It returns the kinds it actually filled in — i.e. the kinds this client CANNOT
// work. That set is the complement of the client's real registrations, so it is
// what consumedQueues derives the consumed queue set from: no second, hand-kept
// list of "what this pod can do" to drift out of sync with the AddWorker calls.
func addRescueOnlyWorkers(workers *river.Workers) map[string]bool {
	rescueOnly := map[string]bool{}
	for kind, reg := range rescueRegistrations() {
		if err := reg.register(workers); err == nil {
			rescueOnly[kind] = true
		}
	}
	return rescueOnly
}
