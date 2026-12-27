package jobs

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
	"github.com/vulngraph/vulngraph/internal/obs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// enrichSweepLimit is the page size for each ClickHouse query in the sweep.
const enrichSweepLimit = finding.DefaultLimit

// enrichSweepMax caps the total findings enqueued per execution, sized to drain
// the never-enriched backfill (Phase 1) in bounded batches and then return to
// drift correction (Phase 2). The enrichQueueMax backpressure guard skips the
// slice when the queue is already deep, so the burst self-throttles.
const enrichSweepMax = 2500

// defaultEnrichMaxAge is the freshness backstop: even an unchanged finding is
// re-enriched once its last enrichment is older than this, so graph-context
// drift the input fingerprint can't see (a new blast-radius asset, a new peer
// finding) is still picked up — just not every cycle. Overridable via
// ENRICH_MAX_AGE. Long enough that the fingerprint gate does most of the work —
// genuinely changed findings are still enriched immediately at ingest time; the
// backstop only catches graph-context drift.
const defaultEnrichMaxAge = 24 * time.Hour

// EnrichArgs scores one finding through the enrichment pipeline. Carries only
// FindingID (not the full Finding struct) so:
//  1. River job rows are ~50 bytes instead of ~1500 bytes (10k jobs ≈ 15MB → 500KB)
//  2. ByArgs uniqueness hashes a stable ID not volatile Score/ScoreBand/EnrichedAt,
//     so re-enqueueing the same finding deduplicates correctly.
//
// The worker re-fetches the full finding from ClickHouse at the start of Work.
type EnrichArgs struct {
	FindingID string `json:"finding_id"`
}

func (EnrichArgs) Kind() string { return "enrich" }

// InsertOpts keeps enrich jobs on their own queue (so they never starve the
// LLM-bound respond queue) and unique per finding while queued/running.
func (EnrichArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:      queueEnrich,
		UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: uniqueStates},
	}
}

// enricher is the slice of the enrich service the worker needs (a narrow
// consumer interface so Work is unit-testable; *enrich.Service satisfies it).
type enricher interface {
	Enrich(ctx context.Context, f finding.Finding) (enrich.Score, error)
}

// FindingFetcher re-fetches a finding by ID at the start of each enrich job.
// finding.Service satisfies it.
type FindingFetcher interface {
	Get(ctx context.Context, id string) (finding.Finding, error)
}

// SuppressionChecker reports whether a finding has been silenced. suppress.Service
// implements it; nil disables the check (e.g. in tests).
type SuppressionChecker interface {
	IsSuppressed(ctx context.Context, findingID string) (bool, error)
}

// EnrichCache gates re-enrichment (the last input fingerprint + enrich time per
// finding) and dedupes alerts (the urgency each finding last alerted at).
// enrichcache.Service implements it. Optional — a nil cache disables the gate
// (every job enriches) and the dedupe (every alertable enrich alerts).
type EnrichCache interface {
	SweepProgressStore
	Get(ctx context.Context, findingID string) (enrichcache.Entry, error)
	Put(ctx context.Context, e enrichcache.Entry) error
	InvalidateFingerprints(ctx context.Context, findingIDs []string) error
	AlertState(ctx context.Context, findingID string) (enrichcache.AlertState, error)
	RecordAlert(ctx context.Context, a enrichcache.AlertState) error
}

// GraphContextProvider supplies the two graph-derived inputs that drive the
// enrichment fingerprint. Point queries only — must be cheap enough to
// run on every enrich call, including cache-hit paths.
// *asset.Service + *finding.Service implement the two halves; a concrete
// graphCtxSvc in cmd/graph combines them.
type GraphContextProvider interface {
	// IsExposedEdge reports whether resourceID has a confirmed exposed_to_internet
	// edge. It feeds only the change fingerprint, which must agree with the graph
	// engine's confirmed-only exposed flag.
	IsExposedEdge(ctx context.Context, resourceID string) (bool, error)
	// PrivescBucket returns the bucketed count of ciem_privesc findings on
	// resourceID ("0","1","2-3","4+").
	PrivescBucket(ctx context.Context, resourceID string) (string, error)
}

// EnrichWorker scores a finding and, if the enriched score reaches the pipeline
// threshold and the finding isn't suppressed, enqueues the decision. This is the
// trigger flip: the decision pipeline is gated on the contextual score, never
// raw severity.
type EnrichWorker struct {
	river.WorkerDefaults[EnrichArgs]
	enrich   enricher
	findings FindingFetcher // re-fetches the finding at job start (args carry ID only)
	suppress SuppressionChecker
	cache    EnrichCache          // nil => no change-gate (always enrich)
	graph    GraphContextProvider // nil => graph context omitted from fingerprint
	maxAge   time.Duration        // freshness backstop; <=0 => defaultEnrichMaxAge
	now      func() time.Time
	notify   NoticeDeliverer     // nil => no outbound alerting
	carriers AlertCarrier        // nil => every alertable finding alerts for itself
	sweep    CorrelationSweep    // nil => correlation state omitted from fingerprint
	coverage *stickySBOMCoverage // nil => repository SBOM coverage omitted from fingerprint
	metrics  *obs.Metrics        // nil => change latency not measured
	scored   *ScoredLines        // nil => one finding_scored line per run per page
}

// CorrelationSweep reports whether a current correlation sweep stands behind
// the graph's blast walks. asset.Service implements it.
type CorrelationSweep interface {
	CorrelationCurrent(ctx context.Context) (bool, error)
}

// clock returns the worker's time source, defaulting to time.Now so a
// zero-value worker (tests that don't set now) still works.
func (w *EnrichWorker) clock() time.Time {
	if w.now != nil {
		return w.now()
	}
	return time.Now()
}

// unmeasuredRetryAfter is how soon a finding enriched with an unmeasured
// source (enrich.Score.Unmeasured — e.g. EPSS before its catalog first loads,
// a failed corroboration query) is re-enriched, instead of riding the
// freshness backstop: its inputs fingerprint is unchanged, so without this the
// missing contribution would persist for a whole backstop period.
const unmeasuredRetryAfter = 30 * time.Minute

// sweepOutageRetryAfter is how soon a finding whose only unmeasured sources
// await a correlation sweep (enrich.Score.AwaitingSweep: none completed within
// the edge freshness window) is re-enriched. Retrying sooner measures nothing
// until correlation recovers, and at unmeasuredRetryAfter an outage would
// re-enrich, and re-decide, the whole estate every 30 minutes. Once a sweep
// covers it, the finding is measured within this interval.
const sweepOutageRetryAfter = 2 * time.Hour

// cacheStamp is the EnrichedAt recorded in the change-gate cache. A score with
// an unmeasured source is stamped as if enriched (backstop - retry) ago, so the
// gate lets the next visit through after the retry interval rather than after
// the full backstop: unmeasuredRetryAfter, or sweepOutageRetryAfter when every
// unmeasured source awaits a correlation sweep.
func (w *EnrichWorker) cacheStamp(findingID string, score enrich.Score) time.Time {
	now := w.clock()
	retry := unmeasuredRetryAfter
	if len(score.Unmeasured) > 0 && len(score.AwaitingSweep) == len(score.Unmeasured) {
		retry = sweepOutageRetryAfter
	}
	backstop := w.backstopFor(findingID)
	if len(score.Unmeasured) == 0 || backstop <= retry {
		return now
	}
	return now.Add(retry - backstop)
}

func (w *EnrichWorker) backstop() time.Duration {
	if w.maxAge > 0 {
		return w.maxAge
	}
	return defaultEnrichMaxAge
}

// backstopJitter is how far a finding's freshness backstop sits from
// ENRICH_MAX_AGE, either way, as a fraction of it.
const backstopJitter = 0.25

// backstopFor is the freshness backstop of one finding: ENRICH_MAX_AGE moved
// by up to backstopJitter either way, by a hash of its id, so the same
// finding always gets the same backstop. A logic re-score or a large sync
// stamps a whole cohort at once; with one backstop for every finding the
// cohort came due again together a day later, every day. With a backstop per
// finding the cohort spreads over half a backstop on its first return, and
// further on every one after, since each finding keeps its own period.
func (w *EnrichWorker) backstopFor(findingID string) time.Duration {
	h := fnv.New64a()
	_, _ = h.Write([]byte(findingID))
	unit := float64(h.Sum64()%10_001)/10_000*2 - 1 // [-1, 1]
	return time.Duration(float64(w.backstop()) * (1 + backstopJitter*unit))
}

// forgetFingerprint clears the cached fingerprint of a finding that is gone
// or resolved, so it is no longer counted among the open findings on an older
// logic version (enrichcache.StaleLogic): a finding that aged out without a
// resolve would otherwise hold a re-enrichment pass open forever.
// Best-effort: a failed clear leaves it counted until the next visit.
func (w *EnrichWorker) forgetFingerprint(ctx context.Context, findingID string) {
	if w.cache == nil {
		return
	}
	if err := w.cache.InvalidateFingerprints(ctx, []string{findingID}); err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("finding_id", findingID).Msg("enrich: clearing a gone finding's fingerprint failed")
	}
}

// Timeout overrides River's 1-minute default. Enrich runs several graph/CH
// reads (safety, exposure, blast radius) per finding; under a deep enrich
// backlog a CH pool wait can exceed a minute, so the default killed
// enrichments that would otherwise complete.
func (EnrichWorker) Timeout(_ *river.Job[EnrichArgs]) time.Duration {
	return 5 * time.Minute
}

func (w *EnrichWorker) Work(ctx context.Context, job *river.Job[EnrichArgs]) error {
	if pending := enrichwork.FromContext(ctx); pending != nil {
		client, err := river.ClientFromContextSafely[pgx.Tx](ctx)
		if err != nil {
			return fmt.Errorf("Work: batch handoff client: %w", err)
		}
		err = enrichwork.Forward(ctx, pending, client, job, []enrichwork.Input{{ID: job.Args.FindingID}}, job.Priority)
		if errors.Is(err, enrichwork.ErrFull) {
			return river.JobSnooze(enrichBackfillDelay)
		}
		return err
	}
	start := time.Now()
	// Re-fetch the full finding from CH. Args carry only FindingID (smaller payload,
	// stable uniqueness hash). ErrNotFound means the finding was deleted — skip.
	f, err := w.findings.Get(ctx, job.Args.FindingID)
	if err != nil {
		if errors.Is(err, finding.ErrNotFound) {
			w.forgetFingerprint(ctx, job.Args.FindingID)
			return nil
		}
		return fmt.Errorf("Work: get finding %s: %w", job.Args.FindingID, err)
	}
	// A resolved finding is history: readers hide it, nothing decides on it, and
	// enriching it is what re-sent "New critical finding" for already-fixed CVEs
	// every time a correlate sweep re-enqueued its resource.
	if f.Resolved() {
		log.FromContext(ctx).Debug().Str("finding_id", f.ID).Msg("enrich skipped — finding resolved")
		w.forgetFingerprint(ctx, f.ID)
		return nil
	}
	// An alert-only runtime sensor finding is never scored (ADR 103).
	if f.AlertOnly() {
		// Never scored, so its cache entry would only ever hold an old
		// version's fingerprint and keep a re-score pass open.
		w.forgetFingerprint(ctx, f.ID)
		return nil
	}

	// The cache entry is read before the fingerprint: a graph read that fails
	// below carries the entry's last measured value forward (CarryForward).
	// Fail-open: a cache read error leaves nothing to carry and no gate.
	var (
		cached   enrichcache.Entry
		cacheHit bool
	)
	if w.cache != nil {
		if e, err := w.cache.Get(ctx, f.ID); err == nil {
			cached, cacheHit = e, true
		}
	}
	scorer, peers := w.preparePeers(ctx, []finding.Finding{f})
	p, skip := w.prepareEnrichment(ctx, f, cached, cacheHit, peers[f.ID])
	if skip {
		return nil
	}

	score, err := scorer.Enrich(ctx, f)
	if err != nil {
		return fmt.Errorf("Work: %w", err)
	}
	log.FromContext(ctx).Info().
		Str("finding_id", f.ID).
		Uint8("score", score.Value).Str("band", string(score.Band)).
		Dur("elapsed", time.Since(start)).
		Msg("finding enriched")

	// A resolve can land while this enrich runs. For an alertable score, re-read
	// before writing anything: a just-resolved finding must neither alert as
	// "New" nor get a cache entry and alert state back after the resolve
	// observer cleared them (which would also delay its regression alert).
	// Only alertable scores pay for the read — elsewhere the stale entry costs
	// at most one deferred re-enrich.
	if alertable(score) {
		if fresh, err := w.findings.Get(ctx, f.ID); err == nil && fresh.Resolved() {
			log.FromContext(ctx).Info().Str("finding_id", f.ID).
				Msg("enrich: finding resolved during enrichment — nothing recorded, no alert")
			return nil
		}
	}

	return w.finishEnrichment(ctx, p, score, true)
}

// EnrichSweepArgs is the periodic tick that re-enriches findings, picking up
// context that has drifted since they were last scored (new blast radius, KEV
// escalation, team history). The ingest-time enqueue layers on top for freshness.
type EnrichSweepArgs struct {
	BackfillOnly bool `json:"backfill_only,omitempty"`
}

func (EnrichSweepArgs) Kind() string { return "enrich_sweep" }

// enrichSweepMaxAttempts is 2, not River's library default of 25, for the same
// reason correlate carries 2 (internal/jobs/correlate.go).
//
// Backfill retries restart from page one. Drift resumes its durable enumeration
// checkpoint; normal continuation uses snooze and does not consume attempts.
// A failure tied to the query rather than the moment can reproduce on every
// attempt, and River's
// default backoff policy would schedule the next one a day and a half out; worse,
// wedged retryable rows suppress the fresh periodic ticks that would have
// succeeded, and they still count toward queue-depth backpressure as if they
// were real work in flight.
//
// 2 is right because a periodic tick is its own retry: this job re-derives its
// whole work set from ClickHouse every ENRICH_INTERVAL, so the next tick is
// strictly better than a backed-off attempt at the same tick. One extra attempt
// covers a genuinely transient blip; anything past that is a bug to fix, not to
// retry.
const enrichSweepMaxAttempts = 2

// Unique by state: a periodic tick landing while a sweep is already queued or
// running is dropped, not stacked behind it.
func (args EnrichSweepArgs) InsertOpts() river.InsertOpts {
	opts := periodicSingletonOpts(queueEnrich, enrichSweepMaxAttempts)
	// Keep the periodic sweep's existing uniqueness key. The demand-driven
	// backfill has its own singleton and can wake while a periodic is scheduled.
	opts.UniqueOpts.ByArgs = args.BackfillOnly
	return opts
}

// EnrichSweepWorker enumerates finite source ranges and admits durable batch
// work. Drift can precheck cache inputs; the processor still reads fresh full
// findings before scoring. Legacy storage adapters retain per-finding jobs.
type EnrichSweepWorker struct {
	river.WorkerDefaults[EnrichSweepArgs]
	findings FindingLister
	alerts   AlertStatePruner // nil => alert state is never pruned
	progress SweepProgressStore
	checker  enrichmentDriftChecker
	gate     *driftSweepGate // nil => every drift pass walks
}

// newEnrichSweepWorker shares cache/progress/pruning wiring between production
// and complete pipeline fixtures. Fault-injection tests may construct directly.
func newEnrichSweepWorker(findings FindingLister, cache EnrichCache, checker enrichmentDriftChecker, gate *driftSweepGate) *EnrichSweepWorker {
	return &EnrichSweepWorker{findings: findings, alerts: alertStatePruner(cache), progress: cache, checker: checker, gate: gate}
}

// AlertStatePruner drops alert state for findings gone without a resolve.
// enrichcache.Service implements it.
type AlertStatePruner interface {
	PruneAlertStates(ctx context.Context, olderThan time.Time) (int64, error)
}

// alertStateRetention: every open finding is re-enriched at least once per
// freshness backstop (24h), so alert state for a finding not enriched in this
// long belongs to one that is gone (aged out by TTL without a resolve). Pruning
// too eagerly costs one duplicate alert, never a missed one.
const alertStateRetention = 30 * 24 * time.Hour

// backfillSeverities orders the never-enriched backfill most-severe-first so real
// criticals stop hiding at score 0 within hours, not after the whole backlog drains.
var backfillSeverities = []finding.Severity{
	finding.SeverityCritical, finding.SeverityHigh, finding.SeverityMedium, finding.SeverityLow, finding.SeverityInfo,
}

// Timeout overrides River's 1-minute default. drain() paginates up to
// enrichSweepMax findings per phase in enrichSweepLimit-sized pages — several
// dozen List() calls per job execution — and under load the cumulative time
// across enough pages can exceed a minute even though no single page is slow.
// Same failure class EnrichWorker.Timeout already documents, one level up
// (per-tick sweep vs per-finding enrich).
func (EnrichSweepWorker) Timeout(_ *river.Job[EnrichSweepArgs]) time.Duration {
	return 5 * time.Minute
}

func (w *EnrichSweepWorker) Work(ctx context.Context, job *river.Job[EnrichSweepArgs]) error {
	if pending := enrichwork.FromContext(ctx); pending != nil {
		return w.workBatchSweep(ctx, job, pending)
	}
	backfillOnly := job != nil && job.Args.BackfillOnly
	var continuing bool
	if !backfillOnly {
		var err error
		continuing, err = w.driftPassActive(ctx)
		if err != nil {
			return fmt.Errorf("Work: %w", err)
		}
	}
	var total int
	if !backfillOnly && !continuing && w.alerts != nil {
		if n, err := w.alerts.PruneAlertStates(ctx, time.Now().Add(-alertStateRetention)); err != nil {
			log.FromContext(ctx).Warn().Err(err).Msg("enrich sweep: alert-state prune failed")
		} else if n > 0 {
			log.FromContext(ctx).Info().Int64("rows", n).Msg("enrich sweep: pruned alert state of findings no longer enriched")
		}
	}
	// Phase 1 — backfill never-enriched findings, most-severe first. These sit at
	// score 0 in the monitor band, so a score-sorted worklist hides them entirely.
	// This phase drains the whole backlog over successive ticks, then no-ops.
	//
	// Phase 1 is gated on its OWN ceiling (backfillQueueCeiling), well above the
	// routine-drift one: gating it on the tighter enrichQueueMax would let the
	// pass that creates that depth (the full-corpus reenrich) block the repair,
	// and removing the gate entirely lets the accumulated queue grow without
	// limit across ticks and OOM the worker. So repair gets priority over drift,
	// but not immunity from backpressure.
	// Continuations only finish the existing drift pass. Demand-driven backfill
	// remains a separate higher-priority singleton; avoid repeating its five
	// source probes and alert pruning every time drift yields to queue pressure.
	if !continuing {
		if !sweepHasCapacity(ctx, backfillQueueCeiling) {
			if backfillOnly {
				return river.JobSnooze(enrichBackfillDelay)
			}
			enqueueDeferredBackfill(ctx)
			return nil
		}
		for _, sev := range backfillSeverities {
			if total >= enrichSweepMax {
				break
			}
			n, err := w.drain(ctx, finding.Filter{Unenriched: true, Severity: sev},
				enrichSweepMax-total, river.PriorityDefault)
			if err != nil {
				return fmt.Errorf("Work: backfill %s: %w", sev, err)
			}
			total += n
		}

		if backfillOnly {
			if total > 0 {
				return river.JobSnooze(enrichBackfillDelay)
			}
			return nil
		}
		if total > 0 {
			enqueueDeferredBackfill(ctx)
		}
	}

	// Phase 2 — drift re-enrichment: re-score findings whose graph context (blast
	// radius, KEV escalation, team history, must-fix classification) may have moved
	// since they were last enriched. Sorted oldest-enriched-first (StaleFirst), NOT
	// most-recently-detected: a plain finding.Filter{} sorts by detected_at desc and
	// restarts from the newest finding every tick, so on a corpus bigger than one
	// tick's budget the older tail is never reached at all. Cache hits leave that
	// sort key unchanged, so the production sweep persists its enumeration cursor
	// and pass cutoff across ticks. Admission is not scoring completion. Only the budget
	// Phase 1 left unused, so a large never-enriched backlog still drains first.
	//
	// Phase 2 IS gated on queue depth (unlike Phase 1 above): re-scoring a finding
	// that already has a score is routine convergence work and must not pile onto a
	// deep queue. It also stays at enrichSweepPriority so it can never outrank a new
	// detection or a KEV escalation.
	if total < enrichSweepMax && sweepHasCapacity(ctx, enrichQueueMax) {
		budget := enrichSweepMax - total
		n, err := w.drainDrift(ctx, budget)
		if err != nil {
			return fmt.Errorf("Work: drift pass: %w", err)
		}
		total += n
		// A short page committed EOF. Do not reread progress and accidentally
		// adopt another execution's new pass after this one completed.
		continuing = w.progress != nil && n == budget
	}

	log.FromContext(ctx).Info().Int("findings", total).Msg("enrich sweep enqueued")
	if continuing {
		return river.JobSnooze(enrichSweepContinuationDelay)
	}
	return nil
}

// drain paginates findings matching f and enqueues a per-finding enrich job for
// each — the same EnrichArgs path ingest uses — up to budget. It spreads CH load
// across DefaultLimit-sized pages instead of one giant query. Returns the count
// enqueued.
func (w *EnrichSweepWorker) drain(ctx context.Context, f finding.Filter, budget, priority int) (int, error) {
	f.Limit = enrichSweepLimit
	var (
		cursor string
		total  int
	)
	for total < budget {
		f.Cursor = cursor
		batch, err := w.findings.List(ctx, f)
		if err != nil {
			return total, fmt.Errorf("drain: list findings (cursor=%q): %w", cursor, err)
		}
		if len(batch) == 0 {
			break
		}
		if total+len(batch) > budget {
			batch = batch[:budget-total] // honor the remaining budget exactly
		}
		// Demoted priority: this periodic re-enrich sweep must never queue-block
		// ingest-time enrichment of a new detection or a KEV-escalation re-enrich
		// (see enrichSweepPriority's doc comment).
		enqueueEnrichPriority(ctx, batch, priority)
		total += len(batch)
		if len(batch) < enrichSweepLimit {
			break // last page for this filter
		}
		last := batch[len(batch)-1]
		if f.StaleFirst {
			cursor = finding.EncodeStaleCursor(last)
		} else {
			cursor = finding.EncodeCursor(last, false)
		}
	}
	return total, nil
}

// FindingLister is the slice of the finding service the enrich sweep needs.
type FindingLister interface {
	List(ctx context.Context, f finding.Filter) ([]finding.Finding, error)
}

// enrichQueueMax caps pending enrich jobs queued from ingest-time paths (sync,
// scan). When the enrich queue is already this deep, skip ingest-time enqueue
// and wake durable backfill for the remainder — this prevents a
// large connector sync wave from piling jobs onto an already-deep queue.
const enrichQueueMax = 1000

// backfillQueueCeiling bounds enrich-sweep Phase 1, the never-enriched backfill.
//
// It is deliberately far above enrichQueueMax: a finding at score 0 with
// enriched_at unset is invisible in triage, so repair must not be blocked by a
// queue that routine drift and the full-corpus reenrich pass keep deep. It is
// deliberately NOT absent either — enrichSweepMax caps a single tick, not the
// accumulated queue, so an ungated Phase 1 can still grow without limit across
// ticks.
//
// Pinned to reenrichQueueCeiling plus a margin, not a bare literal: the two
// ceilings must stay correctly ordered, or a full-corpus reenrich pass can hold
// the queue in a band where Phase 1's own lower ceiling trips first and the
// backfill goes dark while reenrich is already self-throttling.
// TestQueueCeilingsAreMeasurable pins the invariant: this must exceed
// reenrichQueueCeiling and stay at or below jobListMaxFirst so the depth probe
// can still measure it. It is a CEILING, not a target — steady state should sit
// far below it once the backfill drains.
const backfillQueueCeiling = reenrichQueueCeiling + 1_000

// jobLister is the one river.Client method the depth checks need, so they are
// unit-testable with a fake.
type jobLister interface {
	JobList(ctx context.Context, params *river.JobListParams) (*river.JobListResult, error)
}

// jobListMaxFirst is River's hard limit on JobListParams.First — it PANICS above
// 10,000 (river@v0.39.0 job_list_params.go). Any queue ceiling compared against a
// JobList-derived depth must therefore be at or below this, which is the constraint
// TestQueueCeilingsAreMeasurable enforces.
const jobListMaxFirst = 10_000

// enrichQueueDepth returns the enrich queue depth, probing only as deep as the
// caller's ceiling needs (deeper than the probe all reads the same). It counts
// every not-yet-finished state — including retryable and pending: without them
// a backlog of timeout-retrying jobs would be invisible to backpressure.
//
// The probe depth MUST be derived from the ceiling — a probe capped below a
// caller's ceiling makes `depth >= ceiling` arithmetically unreachable, silently
// disabling that gate with no symptom beyond a log line that never appears.
func enrichQueueDepth(ctx context.Context, client jobLister, ceiling int) (int, error) {
	probe := ceiling + 1
	if probe > jobListMaxFirst {
		probe = jobListMaxFirst
	}
	list, err := client.JobList(ctx, river.NewJobListParams().Queues(queueEnrich).
		States(uniqueStates...).First(probe))
	if err != nil {
		return 0, fmt.Errorf("enrichQueueDepth: %w", err)
	}
	return len(list.Jobs), nil
}

// sweepHasCapacity reports whether the enrich sweep may enqueue this tick.
// Fail-closed: a failed depth check counts as no capacity. Warn-level so a
// persistently full queue is alertable from logs. No client in context (unit
// tests driving the worker directly) proceeds, matching enqueueEnrich.
func sweepHasCapacity(ctx context.Context, ceiling int) bool {
	client, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if err != nil {
		return true
	}
	depth, err := enrichQueueDepth(ctx, client, ceiling)
	if err != nil || depth >= ceiling {
		log.FromContext(ctx).Warn().Int("queue_depth", depth).Int("ceiling", ceiling).Err(err).
			Msg("enrich sweep skipped — queue at capacity")
		return false
	}
	return true
}

// enqueueEnrichIfCapacity is the backpressure variant of enqueueEnrich.
// Called from SyncWorker so that a full sync wave doesn't overwhelm the queue.
func enqueueEnrichIfCapacity(ctx context.Context, found []finding.Finding) {
	if len(found) == 0 {
		return
	}
	if enrichwork.FromContext(ctx) != nil {
		if queue := changeQueueFromContext(ctx); queue != nil {
			admitUnenriched(ctx, queue, len(found), func(i int) enrichwork.Input {
				return enrichwork.Input{ID: found[i].ID, Source: found[i].Source}
			})
		}
		return
	}
	client, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if err != nil {
		// No client in context (unit tests) — fall back to regular enqueue.
		enqueueEnrich(ctx, found)
		return
	}
	depth, depthErr := enrichQueueDepth(ctx, client, enrichQueueMax)
	if depthErr != nil || depth >= enrichQueueMax {
		// Keep one durable backfill awake until deferred work is measured.
		enqueueDeferredBackfill(ctx)
		log.FromContext(ctx).Debug().Int("queue_depth", depth).
			Msg("enrich queue at capacity — skipping ingest-time enqueue")
		return
	}
	admitted := min(len(found), enrichQueueMax-depth)
	enqueueEnrich(ctx, found[:admitted])
	if admitted < len(found) {
		enqueueDeferredBackfill(ctx)
	}
}

// enqueueEnrich fans out an enrich job per finding on ingest (sync, scan, KEV).
// Every finding is enriched — there is no severity pre-filter; the pipeline gate
// is the enriched score, applied after scoring in EnrichWorker.
//
// Not in the domain-write transaction (the domain write is ClickHouse, which
// can't share River's Postgres tx); a failed enqueue is logged, not fatal — the
// periodic sweep re-enqueues.
func enqueueEnrich(ctx context.Context, found []finding.Finding) {
	enqueueEnrichPriority(ctx, found, river.PriorityDefault)
}

// enrichSweepPriority demotes the periodic full-corpus re-enrich sweep
// (EnrichSweepWorker.drain) below river.PriorityDefault, so it can never
// compete for a worker slot against ingest-time enrichment of a brand-new
// detection or a KEV-escalation re-enrich (both stay at PriorityDefault via
// plain enqueueEnrich). River's priority is a hard ordering, not a tie-break: as
// long as ANY PriorityDefault job is available, zero jobs at this priority run —
// which is what stops the routine, un-urgent half of the backlog from starving
// the urgent half when the queue is deep.
const enrichSweepPriority = river.PriorityDefault + 1

// enqueueEnrichPriority is enqueueEnrich with an explicit River priority
// (1=highest/default, 4=lowest — see river.InsertOpts.Priority). Queue and
// UniqueOpts still come from EnrichArgs.InsertOpts() regardless of priority;
// river.Client.InsertMany merges per-call opts with the args-level opts
// field-by-field (cmp.Or), it does not replace them wholesale.
func enqueueEnrichPriority(ctx context.Context, found []finding.Finding, priority int) {
	// An alert-only runtime sensor finding is never scored (ADR 103). The
	// caller's slice is not modified.
	if slices.ContainsFunc(found, finding.Finding.AlertOnly) {
		found = slices.DeleteFunc(slices.Clone(found), finding.Finding.AlertOnly)
	}
	if len(found) == 0 {
		return
	}
	// Safely: enqueue is best-effort and called from several workers; in
	// production the client is always present, but tolerate its absence (e.g. a
	// unit test driving a producer worker directly) rather than panicking.
	client, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("enqueue enrich: no river client in context")
		return
	}
	// Best-effort producers retain the existing logged-error behavior. The
	// checkpointed sweep checks the same batch result before advancing progress.
	_ = insertEnrichBatches(ctx, client, found, priority)
}

// respondQueueMax caps the number of pending decide jobs. When the respond
// queue exceeds this depth, new decide inserts are silently dropped — the
// agent will re-evaluate on the next enrichment sweep once it drains.
// Without this, a single enrichment sweep can queue tens of thousands of LLM jobs, saturating
// the graph engine connection pool and blocking everything else for hours.
const respondQueueMax = 500

// respondQueueDepth measures the respond (decide) backlog, capped at
// respondQueueMax+1 (deeper than the cap all reads the same). It counts every
// not-yet-finished state via uniqueStates — including retryable and pending:
// without them a backlog of timeout-retrying decide jobs would be invisible to
// this guard (enrichQueueDepth and correlateQueueDepth count them for the same
// reason).
func respondQueueDepth(ctx context.Context, client jobLister) (int, error) {
	list, err := client.JobList(ctx, river.NewJobListParams().Queues("respond").
		States(uniqueStates...).First(respondQueueMax+1))
	if err != nil {
		return 0, fmt.Errorf("respondQueueDepth: %w", err)
	}
	return len(list.Jobs), nil
}

// respondQueueGuard applies the respondQueueMax backpressure decision given an
// already-measured depth/error, logging a Warn on drop so a saturated respond
// queue is alertable from logs rather than a silent drop.
// Returns true if the caller must drop the decide job.
func respondQueueGuard(ctx context.Context, f finding.Finding, depth int, depthErr error) bool {
	if depthErr != nil || depth >= respondQueueMax {
		log.FromContext(ctx).Warn().Int("queue_depth", depth).Int("ceiling", respondQueueMax).
			Err(depthErr).Str("finding_id", f.ID).
			Msg("decide skipped — respond queue at capacity")
		return true
	}
	return false
}

// enqueueDecide enqueues the decision for one (already enriched, above-threshold)
// finding, subject to the respondQueueMax depth guard.
// Client-safe like enqueueEnrich so the enrich worker is unit-testable.
func enqueueDecide(ctx context.Context, f finding.Finding) {
	client, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("enqueue decide: no river client in context")
		return
	}
	// Depth guard: fail-closed. If the list fails (DB busy), treat as full
	// and skip — better to miss one decide job than flood the queue under load.
	// The next enrich sweep will re-queue once the agent drains.
	depth, depthErr := respondQueueDepth(ctx, client)
	if respondQueueGuard(ctx, f, depth, depthErr) {
		return
	}
	if _, err := client.Insert(ctx, DecideArgs{Finding: f}, nil); err != nil {
		log.FromContext(ctx).Error().Err(err).Str("finding_id", f.ID).Msg("enqueue decide failed")
	}
}
