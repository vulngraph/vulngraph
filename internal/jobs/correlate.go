package jobs

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/correlate"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/obs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// maxExposedAssets caps assets processed per correlate sweep in
// invalidateExposedFindings, so this fast/targeted path never loads the whole
// findings corpus into memory at once. Package-level so it's the single
// source of truth for the cap AND the value passed to ListExternalIDs.
//
// 1000, not a larger round number: asset.CHRepo's ListExternal has its own
// outer ceiling, defaultExternalLimit=1000 (a shared safety clamp other
// callers also fall under), and silently clamps anything larger — matching
// that ceiling here keeps the real cap visible in the one constant that
// governs it (see asset.clampExternalLimit's doc comment).
const maxExposedAssets = 1000

// EngineSyncFn is a convenience adapter so worker.go can pass a closure as a EngineSyncer.
type EngineSyncFn func(context.Context) error

func (f EngineSyncFn) Sync(ctx context.Context) error { return f(ctx) }

// Correlator runs the cross-asset correlation rules and writes derived edges.
// *correlate.Service implements it.
type Correlator interface {
	Correlate(ctx context.Context) (int, error)
	PartialCorrelate(ctx context.Context, changedIDs []string) (int, error)
}

// AssetExposer returns IDs of the limit most-recently-seen internet-facing assets
// (public IP or domain set). *asset.Service implements it.
type AssetExposer interface {
	ListExternalIDs(ctx context.Context, limit int) ([]string, error)
}

// FindingsByResource returns findings for the given resource IDs (batch).
// *finding.Service implements it.
type FindingsByResource interface {
	ByResourceIDs(ctx context.Context, ids []string) ([]finding.Finding, error)
}

// EnrichCacheInvalidator clears the input fingerprint of the given findings,
// forcing their next enrich past the change-gate so scores are recomputed with
// current graph context. The rest of each cache entry survives.
// *enrichcache.Service implements it.
type EnrichCacheInvalidator interface {
	InvalidateFingerprints(ctx context.Context, findingIDs []string) error
}

// CorrelateArgs runs a correlation sweep. When ChangedIDs is non-empty it runs
// a partial sweep (only rules relevant to the changed asset types, only the
// needed asset types loaded). When empty it runs the full whole-graph sweep.
type CorrelateArgs struct {
	RefreshID  int64    `json:"refresh_id,omitempty"`
	ChangedIDs []string `json:"changed_ids,omitempty"`
	// RunIDs are the sync runs whose changes a partial covers, for its log and
	// its change latency; at most maxCorrelateRunIDs.
	RunIDs []int64 `json:"sync_run_ids,omitempty"`
}

// maxCorrelateRunIDs bounds the runs one partial names. A coalesced burst
// rarely holds more; past it the remaining runs are not measured.
const maxCorrelateRunIDs = 256

func (CorrelateArgs) Kind() string { return "correlate" }

// InsertOpts puts correlation on its own queue so a large whole-graph join
// never starves the sync or respond queues.
//
// MaxAttempts 2, not River's library default of 25: a full sweep is
// idempotent and self-superseding, so the periodic tick already IS the retry
// — retrying up to 25 times just re-reads the whole view over and over while
// fresh ticks pile in behind it. One retry absorbs a genuine transient blip;
// past that the failure is structural and must SURFACE rather than grind.
// Same reasoning as RefreshImageVulnArgs.InsertOpts.
//
// An untracked partial runs at priority 2, behind full sweeps. A full sweep
// waiting for worker capacity snoozes, which moves its scheduled_at behind
// every partial queued meanwhile; at one priority River then fetched each of
// those first, each waiting for its own turn at capacity, and a full sweep
// waited behind the whole backlog (2026-12-26: 173 minutes without one). A
// full sweep covers the partials' changes too. A tracked refresh is a person
// waiting, so its partial keeps the default.
func (a CorrelateArgs) InsertOpts() river.InsertOpts {
	opts := river.InsertOpts{Queue: queueCorrelate, MaxAttempts: 2}
	if len(a.ChangedIDs) > 0 && a.RefreshID == 0 {
		opts.Priority = partialCorrelatePriority
	}
	return opts
}

// partialCorrelatePriority is an untracked partial's River priority; full
// sweeps keep River's default, 1.
const partialCorrelatePriority = 2

// correlateBootDelay holds the boot sweep back until the deploy's sync wave has
// written its first rows, so correlate does not join syncs, enrich and the
// The graph engine rebuild in saturating ClickHouse CPU. The serve pod's ClickHouse BFS
// fallback covers the gap.
const correlateBootDelay = 5 * time.Minute

// fullCorrelateOpts makes the whole-graph sweep a singleton. ByArgs, so a
// pending partial sweep (non-empty ChangedIDs, same kind) never suppresses a
// full one. Queue and MaxAttempts fall through to CorrelateArgs.InsertOpts.
func fullCorrelateOpts() *river.InsertOpts {
	return &river.InsertOpts{UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: uniqueStates}}
}

// EnqueueBootCorrelate schedules the worker's one boot-time full sweep,
// correlateBootDelay out. It is an explicit insert rather than RunOnStart
// because only the River leader runs periodics, and the leader may be the
// scanner pod. A full sweep already queued or running — a sibling replica's
// boot sweep, or the periodic tick — makes this a no-op.
func EnqueueBootCorrelate(ctx context.Context, client jobInserter) error {
	opts := fullCorrelateOpts()
	opts.ScheduledAt = time.Now().Add(correlateBootDelay)
	res, err := client.Insert(ctx, CorrelateArgs{}, opts)
	if err != nil {
		return fmt.Errorf("EnqueueBootCorrelate: %w", err)
	}
	if res.UniqueSkippedAsDuplicate {
		log.FromContext(ctx).Info().Int64("job_id", res.Job.ID).
			Msg("boot correlate skipped — a full sweep is already queued or running")
	}
	return nil
}

// EngineSyncer rebuilds the in-memory graph from ClickHouse. The concrete sync logic
// (which sources to read) is captured in the closure built in worker.go.
// Nil disables the graph engine sync.
type EngineSyncer interface {
	Sync(ctx context.Context) error
}

// LoadSetStreams records a correlation sweep's edge writes against the graph
// load-set marker (see internal/app/loadset). The sweep's edges are collected
// as it publishes them and compared, as one order-independent set, with the set
// the previous full sweep published: only a different set moves the marker, so
// a sweep that re-stamps the same edges does not make the graph worker read
// the whole load set. *asset.Service implements it. Nil disables recording,
// which is only correct where no graph worker gates on the marker.
type LoadSetStreams interface {
	OpenLoadSetStream(ctx context.Context, key string) (context.Context, *asset.LoadSetStream, error)
}

// correlateLoadSet keys the derived edge set. Full and partial sweeps share it:
// a partial sweep rewrites a subset of the same rows, so the next full sweep
// must not compare itself against the full sweep before it.
const correlateLoadSet = "correlate"

// DerivedAssetStore publishes fields that cannot overwrite observations.
type DerivedAssetStore interface {
	BeginDerivedUpdate(context.Context) (time.Time, error)
	PublishFindingRisk(context.Context, time.Time, map[string]uint8) error
}
type FindingRiskSource interface {
	BaseRiskByResource(context.Context) (map[string]uint8, error)
}

// PendingCIVerifier exposes the AWS role targets the CIAccess correlate rule
// found no live iam_role node for in the sweep just completed — live
// candidates for the out-of-band verify_ci_role job. The registered
// *correlate.CIAccess rule instance satisfies it. Nil disables the enqueue
// (e.g. a deployment that hasn't wired the CIAccess rule).
type PendingCIVerifier interface {
	PendingLiveVerify() []correlate.PendingVerify
}

// CorrelateWorker runs one correlation sweep, then:
//  1. Bumps asset scores from high/critical finding severity (when wired)
//  2. Invalidates the enrich cache for exposed assets (score freshness)
//  3. Moves the load-set marker if the derived edge set or the risk
//     generation changed, so the graph worker knows whether to reload
//  4. Rebuilds the in-memory graph (when wired) for real Cypher traversal
type CorrelateWorker struct {
	river.WorkerDefaults[CorrelateArgs]
	correlate     Correlator
	assets        AssetExposer
	findings      FindingsByResource
	enrichCache   EnrichCacheInvalidator
	engine        EngineSyncer                // nil = the graph engine not configured
	engineState   EngineState                 // nil = state unknown, so a partial requests a rebuild
	insertRebuild func(context.Context) error // nil = insert through the context's River client
	loadSet       LoadSetStreams              // nil = load-set marker recording disabled
	findingsList  FindingRiskSource           // nil = finding scoring disabled
	derivedAssets DerivedAssetStore           // nil = finding scoring disabled
	ciAccess      PendingCIVerifier           // nil = verify_ci_role enqueue disabled
	metrics       *obs.Metrics                // nil = correlate sweep metrics disabled
	runs          changeRunStore              // nil = partial change latency not measured
}

// Timeout overrides River's default 1-minute job timeout. Correlate + the graph engine sync
// currently takes several minutes end to end; 20 minutes gives headroom for growth.
func (w *CorrelateWorker) Timeout(_ *river.Job[CorrelateArgs]) time.Duration {
	return 20 * time.Minute
}

func (w *CorrelateWorker) Work(ctx context.Context, job *river.Job[CorrelateArgs]) error {
	if len(job.Args.ChangedIDs) > 0 {
		// Age alone does not prove a successful full sweep covered this job.
		// Failed/truncated full sweeps must not make queued invalidations vanish.
		if err := validateCorrelateIDs(job.Args.ChangedIDs); err != nil {
			return err
		}
		if err := w.workPartial(ctx, job.Args.ChangedIDs, job.Args.RunIDs); err != nil {
			return err
		}
		if job.Args.RefreshID != 0 {
			return queueRefreshStage(ctx, EngineRebuildArgs{RefreshID: job.Args.RefreshID})
		}
		// A partial closes its load-set stream incomplete, so the marker always
		// moves and a rebuild is a full heavy phase, and the coalescer can emit
		// one a minute. Request it only while the graph holds nothing to serve;
		// otherwise the next full sweep carries the partial's edges.
		if w.engineNeedsBuild() {
			w.enqueueEngineRebuild(ctx)
		}
		return nil
	}
	return w.workFull(ctx, job.Args.RefreshID)
}

// correlateSweepStatus classifies a Correlate/PartialCorrelate error for the
// graph_correlate_sweeps_total metric that GraphCorrelateSweepsFailing pages
// on. context.Canceled is carved out to its own "cancelled" status rather
// than folded into "error", because a full sweep running during a pod
// termination (rolling deploy, node preemption, scale-down) can outlive
// SoftStopTimeout's grace period and get cancelled by River even though
// nothing on the data side went wrong — indistinguishable from a genuine
// ClickHouse timeout or view truncation if counted as "error".
//
// A context.DeadlineExceeded is deliberately NOT carved out: that is a
// genuine "this took too long" signal, exactly what the alert exists to
// catch, and the alert's ratio already excludes "cancelled" from its
// numerator while still counting it in the denominator, so a burst of
// shutdown cancellations lowers the error ratio instead of inflating it.
func correlateSweepStatus(err error) string {
	if errors.Is(err, context.Canceled) {
		return "cancelled"
	}
	return "error"
}

// sweep runs one correlation under a load-set stream. complete says the run
// rewrote the whole derived edge set (a full sweep); a partial run's set is
// unknown, which always moves the marker.
//
// The stream is closed on every path, including failure: a failed sweep may
// have published a prefix of its edges, and that prefix is a change the graph
// worker must see.
func (w *CorrelateWorker) sweep(ctx context.Context, complete bool, run func(context.Context) (int, error)) (int, error) {
	if w.loadSet == nil {
		return run(ctx)
	}
	streamCtx, stream, err := w.loadSet.OpenLoadSetStream(ctx, correlateLoadSet)
	if err != nil {
		return 0, fmt.Errorf("load-set marker: %w", err)
	}
	n, runErr := run(streamCtx)
	if closeErr := stream.Close(ctx, complete && runErr == nil); closeErr != nil {
		// The intent stays open, so the graph worker keeps loading. Fail the
		// job anyway: its retry is what closes the intent.
		return n, errors.Join(runErr, fmt.Errorf("load-set marker: %w", closeErr))
	}
	return n, runErr
}

func (w *CorrelateWorker) workPartial(ctx context.Context, changedIDs []string, runIDs []int64) error {
	start := time.Now()
	n, err := w.sweep(ctx, false, func(ctx context.Context) (int, error) {
		return w.correlate.PartialCorrelate(ctx, changedIDs)
	})
	if err != nil {
		w.metrics.ObserveCorrelateSweep("partial", correlateSweepStatus(err))
		return fmt.Errorf("workPartial: %w", err)
	}
	w.metrics.ObserveCorrelateSweep("partial", "ok")
	log.FromContext(ctx).Info().
		Int("edges", n).
		Int("changed_ids", len(changedIDs)).
		Ints64("sync_run_ids", runIDs).
		Dur("elapsed", time.Since(start)).
		Msg("partial correlation complete")
	if w.runs != nil && len(runIDs) > 0 {
		observeRunsReached(ctx, w.metrics, obs.ChangeStagePartialCorrelated, time.Now(), func(ctx context.Context) ([]changeRun, error) {
			return w.runs.Correlated(ctx, runIDs)
		})
	}
	return nil
}

func (w *CorrelateWorker) workFull(ctx context.Context, refreshID int64) error {
	start := time.Now()
	run := w.correlate.Correlate
	if refreshID != 0 {
		verified, ok := w.correlate.(interface {
			CorrelateForRefresh(context.Context) (int, error)
		})
		if !ok {
			return errors.New("tracked refresh requires verified full correlation")
		}
		run = verified.CorrelateForRefresh
	}
	n, err := w.sweep(ctx, true, run)
	if err != nil {
		w.metrics.ObserveCorrelateSweep("full", correlateSweepStatus(err))
		// The graph is rebuilt only on request, so a failed sweep requests one
		// too: the sync re-reads the sweep marker, and once no fresh sweep stands
		// behind the edges, the rebuilt graph serves not-reached nodes as
		// unknown rather than keeping the last good sweep's answer. Unchanged
		// input costs only the read (the load digest skips the rebuild).
		if refreshID == 0 {
			w.enqueueEngineRebuild(ctx)
		}
		return fmt.Errorf("workFull: %w", err)
	}

	// Post-correlate: bump asset scores from high/critical findings so BFS
	// propagates vulnerability risk through the graph on the next the graph engine sync.
	if w.findingsList != nil && w.derivedAssets != nil {
		if err := scoreAssetsFromFindings(ctx, w.findingsList, w.derivedAssets); err != nil {
			w.metrics.ObserveCorrelateSweep("full", correlateSweepStatus(err))
			// The sweep's edges are published and the marker already reflects
			// them. A failed risk publication must not also keep them out of
			// the graph, so the rebuild is still enqueued before the job fails.
			w.enqueueEngineRebuild(ctx)
			return fmt.Errorf("workFull: finding risk: %w", err)
		}
	}

	// Stamped only on a sweep that COMPLETED. This is the signal a duration
	// histogram cannot carry: it only samples the runs that finish, so "most
	// full sweeps stopped completing for a long stretch" is unrepresentable there.
	w.metrics.ObserveCorrelateSweep("full", "ok")
	w.metrics.ObserveCorrelateFullSuccess(float64(time.Now().Unix()))
	log.FromContext(ctx).Info().
		Int("edges", n).
		Dur("elapsed", time.Since(start)).
		Msg("correlation sweep complete")

	// Post-correlate: invalidate enrich cache for exposed assets.
	if w.assets != nil && w.findings != nil && w.enrichCache != nil {
		invalidateExposedFindings(ctx, w.assets, w.findings, w.enrichCache)
	}

	if refreshID == 0 {
		w.enqueueEngineRebuild(ctx)
	}

	// Post-correlate: enqueue a verify_ci_role job for every AWS CI-workflow
	// target the CIAccess rule couldn't match to a live iam_role node this sweep.
	// VerifyCIRoleArgs is unique-while-queued, so this is safe to call
	// every sweep even though PendingLiveVerify resets each run — a target still
	// unresolved next sweep is deduplicated against its own still-pending job,
	// not re-queued on top of it.
	if w.ciAccess != nil {
		enqueueVerifyCIRole(ctx, w.ciAccess.PendingLiveVerify())
	}
	if refreshID != 0 {
		return queueRefreshStage(ctx, EngineRebuildArgs{RefreshID: refreshID})
	}
	return nil
}

// enqueueEngineRebuild queues the graph worker's sync, the worker's only
// trigger once its boot-time syncs are done. The sync decides for itself, from
// the load-set marker, whether it has anything to load. EngineRebuildArgs is
// unique-while-queued, so a burst of correlate completions produces at most
// one queued rebuild.
func (w *CorrelateWorker) enqueueEngineRebuild(ctx context.Context) {
	if w.engine == nil {
		return
	}
	insert := w.insertRebuild
	if insert == nil {
		insert = insertEngineRebuild
	}
	if err := insert(ctx); err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("graph engine rebuild enqueue failed — graph queries may be stale")
	}
}

func insertEngineRebuild(ctx context.Context) error {
	client, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if err != nil {
		return fmt.Errorf("no river client in context: %w", err)
	}
	if _, err := client.Insert(ctx, EngineRebuildArgs{}, nil); err != nil {
		return fmt.Errorf("insert graph_rebuild: %w", err)
	}
	return nil
}

// EngineState is what the worker knows about its in-memory graph.
// *graphstore.Service implements it.
type EngineState interface {
	Ready() bool
	NodeCount() int64
	// SyncReadAt is when the last successful graph sync read the load-set
	// marker, after its admission wait; zero before the first.
	SyncReadAt() time.Time
}

// engineNeedsBuild is true unless the graph is built and holds nodes. An
// unknown state counts as needing a build.
func (w *CorrelateWorker) engineNeedsBuild() bool { return engineStateNeedsBuild(w.engineState) }

func engineStateNeedsBuild(state EngineState) bool {
	return state == nil || !state.Ready() || state.NodeCount() == 0
}

// enqueueVerifyCIRole inserts one VerifyCIRoleArgs job per pending target,
// deduped by (RepoID, TargetARN) — the join key CIAccess used to decide there
// was no live match. Uses the ctx-bound River client so the insert lands in
// the same job-execution transaction as the correlate sweep that produced it;
// the edges/annotations correlate itself writes go to ClickHouse,
// which cannot share this Postgres transaction (see enqueueEnrich), so this is
// the closest equivalent available — same pattern as the EngineRebuildArgs
// enqueue just above. Best-effort: a single insert failure is logged, not fatal.
func enqueueVerifyCIRole(ctx context.Context, pending []correlate.PendingVerify) {
	if len(pending) == 0 {
		return
	}
	client, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("enqueue verify_ci_role: no river client in context")
		return
	}
	seen := make(map[string]bool, len(pending))
	for _, p := range pending {
		key := p.RepoID + "|" + p.TargetARN
		if seen[key] {
			continue
		}
		seen[key] = true
		if _, err := client.Insert(ctx, VerifyCIRoleArgs{
			RepoID: p.RepoID, TargetARN: p.TargetARN, AccountID: p.AccountID,
			WorkflowPath: p.WorkflowPath,
			Condition:    p.Condition,
			Coverage:     p.Coverage,
		}, nil); err != nil {
			log.FromContext(ctx).Error().Err(err).Str("repo", p.RepoID).Str("target_arn", p.TargetARN).
				Msg("enqueue verify_ci_role failed")
		}
	}
}

// Publish a complete derived generation, without rewriting inventory rows.
func scoreAssetsFromFindings(ctx context.Context, src FindingRiskSource, store DerivedAssetStore) error {
	version, err := store.BeginDerivedUpdate(ctx)
	if err != nil {
		return err
	}
	scores, err := src.BaseRiskByResource(ctx)
	if err != nil {
		return err
	}
	return store.PublishFindingRisk(ctx, version, scores)
}

// invalidateExposedFindings:
//  1. Fetches IDs of the most-recently-seen internet-facing assets, up to
//     maxExposedAssets
//  2. Finds their findings
//  3. Clears those open findings' enrich-cache fingerprints
//  4. Re-enqueues enrichment — River deduplicates if already pending
//
// This is a fast, bounded refresh of the maxExposedAssets most-recently-seen
// exposed assets (ordered by last_seen, not by any exposure-change signal). It
// does not cover the whole exposed population; it reaches only
// maxExposedAssets per sweep.
// Full-corpus coverage relies on EnrichSweepWorker's Phase 2 drift pass
// (enrich.go): its StaleFirst sort is self-balancing (re-enriching a finding
// bumps its enriched_at, pushing it to the back of that same sort), so it
// eventually reaches every finding without a persisted cursor. That guarantee
// is conditional on Phase 2 actually getting budget each tick — see
// enrich.go's own comments for the gates that can zero it out.
func invalidateExposedFindings(
	ctx context.Context,
	assets AssetExposer,
	findings FindingsByResource,
	cache EnrichCacheInvalidator,
) {
	logger := log.FromContext(ctx)

	assetIDs, err := assets.ListExternalIDs(ctx, maxExposedAssets)
	if err != nil {
		logger.Warn().Err(err).Msg("post-correlate: list exposed assets failed")
		return
	}
	if len(assetIDs) == 0 {
		return
	}

	// Process in batches to avoid loading all findings at once.
	const batchSize = 500
	var totalEnqueued int
	for i := 0; i < len(assetIDs); i += batchSize {
		end := i + batchSize
		if end > len(assetIDs) {
			end = len(assetIDs)
		}
		batch := assetIDs[i:end]

		rows, err := findings.ByResourceIDs(ctx, batch)
		if err != nil {
			logger.Warn().Err(err).Msg("post-correlate: list affected findings failed (batch)")
			continue
		}
		// ByResourceIDs returns resolved findings too; re-enriching those every
		// sweep is what re-sent "New finding" for already-fixed CVEs.
		affected := make([]finding.Finding, 0, len(rows))
		for _, f := range rows {
			if !f.Resolved() {
				affected = append(affected, f)
			}
		}
		if len(affected) == 0 {
			continue
		}

		ids := make([]string, len(affected))
		for j, f := range affected {
			ids[j] = f.ID
		}
		if err := cache.InvalidateFingerprints(ctx, ids); err != nil {
			logger.Warn().Err(err).Msg("post-correlate: cache invalidation failed (batch)")
			continue
		}
		enqueueEnrich(ctx, affected)
		totalEnqueued += len(affected)
	}
	if totalEnqueued > 0 {
		logger.Info().Int("count", totalEnqueued).Msg("post-correlate enrich enqueued")
	}
}

func severityRank(s finding.Severity) int {
	switch s {
	case finding.SeverityCritical:
		return 4
	case finding.SeverityHigh:
		return 3
	case finding.SeverityMedium:
		return 2
	case finding.SeverityLow:
		return 1
	}
	return 0
}
