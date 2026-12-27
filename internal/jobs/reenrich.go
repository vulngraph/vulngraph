package jobs

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// A full corpus re-enrichment feeds the EXISTING per-finding enrich path rather
// than computing scores itself. A finding is normally only re-enriched when its
// underlying check re-emits it, so a logic-version bump would otherwise leave the
// whole open corpus stuck on stale scoring until each finding happens to change
// again; this mechanism walks the corpus and re-enqueues everything explicitly.
//
// A separate bulk-compute path would be faster, but it would need a second scoring
// implementation that must never disagree with this one, and it would rewrite
// every row from a single snapshot — one degraded provider would poison the whole
// corpus at once rather than one finding at a time. Reusing the per-finding path
// costs more wall-clock time but carries none of that risk: it is the same code
// that already scores everything, paced so it never starves live enrichment.
const (
	// reenrichRoundDelay paces the rounds so enrichment drains between them. This is
	// what keeps the job short-lived: each round enqueues and exits in seconds
	// instead of one job babysitting a multi-hour drain.
	reenrichRoundDelay = 5 * time.Minute
	// reenrichChunk is how many findings one round enqueues at the default
	// budget (DefaultReenrichPerMinute), sized to the PESSIMISTIC drain rate
	// rather than the average: during a pass every enqueued job does real
	// (slow) work, not the cheap skip most jobs normally take. Set below the
	// worst-case drain rate so queue depth trends down, not up, across a pass.
	// See TestReenrichPacingDrainsEachRoundAndFinishesWithinADay, which asserts this arithmetic.
	// REENRICH_FINDINGS_PER_MINUTE sets another budget (reenrichChunkFor).
	reenrichChunk = DefaultReenrichPerMinute * int(reenrichRoundDelay/time.Minute)
	// reenrichQueueCeiling skips a round when the enrich queue is already deeper than
	// this, so the pass never dumps a full corpus's worth of jobs onto a backlogged
	// worker (enrich.go's sweepHasCapacity guards the same risk). In batch mode
	// the depth is the pending table's (reenrichQueue). Must stay below
	// jobListMaxFirst or the River depth probe can never observe it as reached.
	reenrichQueueCeiling = 8_000
	// reenrichCorpusHigh is the design ceiling on the open-finding corpus that the
	// round budget is sized for. Raise it if a deployment's open-finding count
	// approaches it.
	reenrichCorpusHigh = 250_000
	// reenrichMaxSkips bounds consecutive backpressure skips, on their own budget
	// separate from Round: a skipped round enqueues nothing, so charging it against
	// the round budget would let sustained enrich-queue depth abort the pass without
	// processing a single finding. 144 skips at reenrichRoundDelay is well past any
	// transient backlog, and the budget resets on the first productive round.
	reenrichMaxSkips = 144
	// reenrichMaxRestarts bounds how often a converged pass walks the findings
	// that still carry an older logic version (see converge).
	reenrichMaxRestarts = 3
	// reenrichMaxDrainWaits bounds how long a converged walk waits for the
	// enrich queue to drain before it counts the stale findings anyway: a day
	// at reenrichRoundDelay. It is its own budget, apart from the backpressure
	// skips, so a busy queue delays the count but never abandons the pass;
	// counting early only re-enqueues findings still in flight, which dedupes.
	reenrichMaxDrainWaits = 288
	// reenrichDrainedDepth is the enrich queue depth below which a converged
	// walk counts the stale findings: while the jobs it enqueued are still
	// queued, every one of them reads stale. Live enrichment keeps the queue
	// from ever reaching 0, and a stale walk that re-enqueues a finding still
	// in flight costs only a deduplicated insert.
	reenrichDrainedDepth = 100
	// reenrichTimeout bounds ONE round: a page read plus a batched insert. Rounds are
	// deliberately small, so this needs no relation to the multi-hour total.
	reenrichTimeout = 5 * time.Minute
)

// ReenrichAllArgs drives one round of a full corpus re-enrichment.
//
// Rounds are self-continuing: each enqueues a chunk of the stalest open findings,
// then schedules the next round. Termination is "no open finding is older than the
// cutoff", which needs no persisted cursor — re-enriching bumps enriched_at, pushing
// a finding to the back of the same ordering (the self-balancing property
// EnrichSweepWorker's drift pass already relies on).
type ReenrichAllArgs struct {
	// Round counts rounds, for logging and the runaway backstop. It also makes each
	// continuation's args distinct, which matters: with identical args River's
	// UniqueOpts would refuse to insert the next round while this one is still
	// running, and the pass would stop after one chunk.
	Round int `json:"round"`
	// Skips counts consecutive rounds skipped for enrich-queue backpressure. It is
	// separate from Round because a skipped round enqueues nothing: charging it to
	// the round budget made backpressure — the mechanism protecting the worker —
	// the thing that aborted the pass. It also keeps each retry's args distinct so
	// River's ByArgs dedup doesn't swallow the continuation.
	Skips int `json:"skips"`
	// Cutoff (unix seconds) is the instant the pass began. Findings enriched before
	// it still need reprocessing. Zero means "this is the first round — stamp now",
	// which is what the boot trigger inserts.
	Cutoff int64 `json:"cutoff"`
	// Version is the enrichcache.Signature this chain is converging toward,
	// stamped on the round that (re)started it. Checked every round against the
	// CURRENT Signature (Work) rather than trusted blindly: without this, a
	// chain that started under an old version keeps chasing its own stale cutoff
	// forever, and insertReenrichIfIdle's "a pass already exists" guard means a
	// later version bump never gets a pass of its own while the old chain is still
	// alive. Empty (the zero value) never equals a real version string, so the very
	// next round any in-flight chain runs restarts it against the current version.
	Version string `json:"version"`
	// AfterID is the walk cursor: the last id enqueued by the previous productive
	// round. Empty means "start at the beginning" — every finding id sorts after "".
	// It lives in the job args because river_job already persists them, so the pass
	// needs no table of its own.
	//
	// The pass needs a cursor because ordering by enriched_at ASC is not
	// self-balancing, and cannot be: the epoch-stamped head refills (see finding.openKEVIDsBehindCutoffQ), so ordering over a column the
	// write path resets can never converge. A SKIPPED round must preserve this
	// value rather than advance it — a skipped round enqueues nothing, so advancing
	// would silently skip a whole page.
	AfterID string `json:"after_id,omitempty"`
	// Restarts counts the stale walks this pass ran after a walk converged
	// with findings still on an older logic version (converge). It also keeps
	// a restarted round's args distinct.
	Restarts int `json:"restarts,omitempty"`
	// StaleWalk marks a walk over only the findings the cache records under an
	// older logic version (enrichcache.StaleLogicIDs), never the whole corpus.
	StaleWalk bool `json:"stale_walk,omitempty"`
	// DrainWaits counts the rounds a converged walk waited for the enrich
	// queue to drain (converge), on its own budget (reenrichMaxDrainWaits).
	DrainWaits int `json:"drain_waits,omitempty"`
	// Corpus is true once the known-exploited findings are walked: a pass
	// walks them first (false), then every open finding from the start. A
	// logic change is most likely to move a KEV finding's band, and in id
	// order a stale page-band verdict could wait the whole pass.
	Corpus bool `json:"corpus,omitempty"`
	// Urgent is the walk after the known-exploited one that this round is on
	// (reenrichPhaseHot or a band in reenrichUrgentBands; see urgentPhases),
	// "" on the KEV walk and the corpus walk. The KEV walk moves on to the
	// urgent walks, and they to the corpus.
	Urgent string `json:"urgent,omitempty"`
	// Backfill is the backfilled field (enrichcache.Backfill) this round
	// fills, once no finding needs a re-score: the walk over the findings a
	// backfill of that field has still to fill (ADR 116). "" on every
	// re-score walk.
	Backfill string `json:"backfill,omitempty"`
}

func (ReenrichAllArgs) Kind() string { return "reenrich_all" }

// InsertOpts puts rounds on their own single-worker lane so a pass can never occupy
// an enrich slot, and dedups by args so a re-inserted identical round is a no-op.
func (ReenrichAllArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue: queueReenrich,
		UniqueOpts: river.UniqueOpts{
			ByArgs:  true,
			ByState: uniqueStates,
		},
	}
}

// reenrichPager walks the known-exploited findings and the hot scope by id
// from a caller-held cursor. finding.Service implements it.
type reenrichPager interface {
	OpenKEVIDsBehindCutoff(ctx context.Context, cutoff time.Time, afterID string, limit int) ([]string, error)
	OpenScopedIDsBehindCutoff(ctx context.Context, cutoff time.Time, sources, checkIDs []string, afterID string, limit int) ([]string, error)
}

// fullPassMarker records which enrichment logic (enrichcache.Signature) the
// corpus has been fully processed for, and counts and lists the findings a
// re-score or a backfill has still to reach. enrichcache.Service implements it.
type fullPassMarker interface {
	FullPassChecker
	MarkFullPassComplete(ctx context.Context) error
	// RecordRetrigger counts a periodic restart of the deployed logic's pass.
	RecordRetrigger(ctx context.Context) (int, error)
	StaleLogic(ctx context.Context) (int, error)
	StaleLogicIDs(ctx context.Context, band, afterID string, limit int) ([]string, error)
	PendingBackfill(ctx context.Context) (int, error)
	BackfillIDs(ctx context.Context, f enrichcache.Field, afterID string, limit int) ([]string, error)
	backfillRecorder
}

// ReenrichObserver records the pass's progress. *obs.Metrics implements it.
type ReenrichObserver interface {
	// ObserveStaleLogic records the findings still on an older logic version;
	// known false means the count failed and the reading is unknown.
	ObserveStaleLogic(n int, known bool)
	ObserveReenrichAdmitted(n int)
}

// ReenrichWorker runs one round of the full pass. A nil findings pager disables it.
type ReenrichWorker struct {
	river.WorkerDefaults[ReenrichAllArgs]
	findings reenrichPager
	cache    fullPassMarker
	// perMinute and maxPerMinute are the floor and ceiling of the findings a
	// pass admits per minute (REENRICH_FINDINGS_PER_MINUTE and _MAX); zero is
	// the default. A round runs at the ceiling while change-driven work is idle.
	perMinute    int
	maxPerMinute int
	// hot replaces enrichcache.LogicVersionHotScope in tests; nil in production.
	hot *enrichcache.HotScope
	// backfill fills the backfilled fields once nothing needs a re-score;
	// nil leaves them pending (the pass is then never recorded complete
	// while a backfill is due).
	backfill fieldBackfiller
	// metrics is nil when the process exports none.
	metrics ReenrichObserver
	// clock is injectable so tests can assert cutoff handling without sleeping.
	clock func() time.Time
	// pending replaces the enrichwork repo the middleware puts in the context,
	// so tests can drive batch mode without Postgres. Nil in production.
	pending func(context.Context) reenrichPending
	// waveLane reads whether any process consumes the re-score wave's lane;
	// nil reads River's queue records.
	waveLane func(context.Context) laneConsumption
}

// waveLaneConsumption is whether any process works the re-score wave's lane.
func (w *ReenrichWorker) waveLaneConsumption(ctx context.Context) laneConsumption {
	if w.waveLane != nil {
		return w.waveLane(ctx)
	}
	return readLaneConsumption(ctx, riverQueueRecords(ctx), queueReenrichBulk, w.now())
}

func (w *ReenrichWorker) Timeout(_ *river.Job[ReenrichAllArgs]) time.Duration {
	return reenrichTimeout
}

func (w *ReenrichWorker) now() time.Time {
	if w.clock != nil {
		return w.clock()
	}
	return time.Now()
}

func (w *ReenrichWorker) Work(ctx context.Context, job *river.Job[ReenrichAllArgs]) error {
	if w.findings == nil {
		return nil // full-pass re-enrichment not wired in this deployment
	}
	next, err := w.round(ctx, job.Args)
	if err != nil || next == nil {
		return err
	}
	return w.schedule(ctx, *next)
}

// round does one round's work and returns the continuation to schedule, or
// nil when the pass ends here.
func (w *ReenrichWorker) round(ctx context.Context, args ReenrichAllArgs) (*ReenrichAllArgs, error) {
	logger := log.FromContext(ctx)

	// The version this chain is converging toward has moved on — restart as a
	// fresh pass against the CURRENT version instead of continuing to chase a
	// stale target. See the Version field doc for why this is load-bearing, not
	// defensive: without it, this is the ONLY full pass that will ever run.
	if args.Version != enrichcache.Signature() {
		logger.Warn().Str("from_version", args.Version).Str("to_version", enrichcache.Signature()).
			Int("abandoned_round", args.Round).
			Msg("reenrich: logic version changed mid-pass — restarting against the current version")
		args = ReenrichAllArgs{Version: enrichcache.Signature()}
	}
	round := args.Round

	// Stamp the cutoff on the first round and carry it forward, so the pass targets
	// the corpus as it stood when the version changed. Re-deriving "now" each round
	// would chase its own tail: findings enriched by round 1 would qualify again in
	// round 2, and the pass would never terminate.
	cutoff := time.Unix(args.Cutoff, 0).UTC()
	if args.Cutoff <= 0 {
		cutoff = w.now()
	}

	// The backstop is sized at the floor, the rate that needs the most rounds.
	if round >= reenrichMaxRoundsFor(reenrichChunkFor(w.floor())) {
		// Something is not stamping enriched_at — a permanently failing enrich, or a
		// corpus larger than this backstop anticipated. Either way, stopping loudly
		// beats looping forever, and NOT marking the pass complete is deliberate: the
		// corpus genuinely has not converged.
		logger.Error().Int("round", round).Time("cutoff", cutoff).
			Msg("reenrich: hit the round backstop without converging — corpus NOT fully reprocessed")
		return nil, nil
	}
	if args.Skips >= reenrichMaxSkips {
		logger.Error().Int("round", round).Int("skips", args.Skips).Time("cutoff", cutoff).Str("lane", queueReenrichBulk).
			Msg("reenrich: the pending enrichment backlog has been at its ceiling for hours while the reenrich_bulk lane " +
				"is consumed — pass abandoned, corpus NOT fully reprocessed")
		return nil, nil
	}

	// Backpressure before adding work, measured on the backlog this round
	// joins. Fail-open without a queue (unit tests driving the worker
	// directly), matching enqueueEnrich's contract. The walks before the
	// corpus (KEV, hot scope, bands) are small and the most likely to change,
	// so they are admitted over a deep backlog; the routine shard limit still
	// keeps them out of the capacity reserved for fresh changes.
	queue := w.queue(ctx)
	urgent := !args.Corpus && !args.StaleWalk
	if queue != nil && !urgent {
		depth, derr := queue.depth(ctx, reenrichQueueCeiling)
		if derr == nil && depth >= reenrichQueueCeiling && w.waveLaneConsumption(ctx) == laneUnconsumed {
			// Nothing drains the wave: no process consumes its lane yet (a
			// split deployment whose GRAPH_LANES does not name it). That is a
			// deployment waiting to be completed, not a saturated queue, so
			// the round waits without counting towards abandoning the pass.
			logger.Warn().Str("lane", queueReenrichBulk).Int("queue_depth", depth).Int("round", round).
				Msg("reenrich: no worker consumes the reenrich_bulk lane — the pass waits until one does " +
					"(add reenrich_bulk to a worker's GRAPH_LANES); fresh enrichment is unaffected")
			next := nextRound(args, cutoff, true, args.AfterID)
			next.Skips = args.Skips
			return &next, nil
		}
		if derr != nil || depth >= reenrichQueueCeiling {
			logger.Warn().Int("queue_depth", depth).Int("round", round).Int("skips", args.Skips).Err(derr).
				Msg("reenrich: enrich queue too deep — skipping this round, will retry")
			next := nextRound(args, cutoff, true, args.AfterID)
			return &next, nil
		}
	}

	perMinute, why := w.rate(ctx, queue)
	if args.Backfill != "" {
		return w.backfillRound(ctx, queue, args, cutoff, perMinute, why)
	}
	chunk := reenrichChunkFor(perMinute)
	ids, err := w.page(ctx, args, cutoff, chunk)
	for err == nil && len(ids) == 0 && !args.Corpus {
		// An exhausted walk before the corpus moves straight on to the next
		// one in this round: an empty hot scope or band costs no round.
		phase, ok := w.nextUrgentPhase(args.Urgent)
		if !ok {
			break
		}
		args.Urgent, args.AfterID = phase, ""
		ids, err = w.page(ctx, args, cutoff, chunk)
	}
	if err != nil {
		return nil, fmt.Errorf("ReenrichWorker: %w", err)
	}
	if len(ids) == 0 && !args.Corpus {
		// Every walk before the corpus is enqueued: walk the whole corpus
		// from the start, under the same cutoff.
		next := nextRound(args, cutoff, false, "")
		next.Corpus, next.Urgent = true, ""
		return &next, nil
	}
	if len(ids) == 0 {
		return w.converge(ctx, queue, args, cutoff)
	}

	admitted := w.enqueue(ctx, queue, ids, args.Corpus || args.StaleWalk)
	if w.metrics != nil {
		w.metrics.ObserveReenrichAdmitted(admitted)
	}
	w.logRound(ctx, args, cutoff, len(ids), admitted, perMinute, why)
	if admitted == 0 {
		// Nothing landed: keep the cursor so the next round retries this page.
		next := nextRound(args, cutoff, true, args.AfterID)
		return &next, nil
	}
	// The cursor advances only past what was admitted.
	next := nextRound(args, cutoff, false, ids[admitted-1])
	return &next, nil
}

// page is the round's walk, in pass order: the known-exploited findings, the
// hot scope's and then each urgent band's stale findings, then (Corpus) the
// findings the cache records a re-score is due for. The stored per-field
// versions are the authority (ADR 116): a bump reaches only the findings in
// its scope, so the walk never visits a finding no bump moved. A pass that
// ends with some still due walks them again (StaleWalk).
func (w *ReenrichWorker) page(ctx context.Context, args ReenrichAllArgs, cutoff time.Time, chunk int) ([]string, error) {
	switch {
	case args.Corpus && w.cache != nil:
		return w.cache.StaleLogicIDs(ctx, "", args.AfterID, chunk)
	case args.Corpus:
		return nil, nil
	case args.Urgent == reenrichPhaseHot:
		scope := w.hotScope()
		return w.findings.OpenScopedIDsBehindCutoff(ctx, cutoff, scope.Sources, scope.CheckIDs, args.AfterID, chunk)
	case args.Urgent != "" && w.cache != nil:
		return w.cache.StaleLogicIDs(ctx, args.Urgent, args.AfterID, chunk)
	}
	return w.findings.OpenKEVIDsBehindCutoff(ctx, cutoff, args.AfterID, chunk)
}

// logRound logs a productive round with the pass's progress: the rate the
// round chose and why, how many findings are still on an older logic version,
// and eta_minutes, a lower bound on how long they take (at the ceiling, with
// no change work waiting). An unread count is logged as unknown (and the stale
// gauge goes absent), never as zero left.
func (w *ReenrichWorker) logRound(ctx context.Context, args ReenrichAllArgs, cutoff time.Time, candidates, admitted, perMinute int, why string) {
	ev := log.FromContext(ctx).Info().
		Int("round", args.Round).Int("candidates", candidates).Int("enqueued", admitted).
		Str("phase", reenrichPhase(args)).Int("budget_per_minute", perMinute).Str("budget_reason", why).
		Int("floor_per_minute", w.floor()).Int("ceiling_per_minute", w.ceiling()).Time("cutoff", cutoff)
	if w.cache != nil {
		stale, err := w.cache.StaleLogic(ctx)
		if w.metrics != nil {
			w.metrics.ObserveStaleLogic(stale, err == nil)
		}
		if err != nil {
			ev = ev.Bool("stale_known", false).AnErr("stale_err", err)
		} else {
			ev = ev.Bool("stale_known", true).Int("stale", stale).Int("eta_minutes", (stale+w.ceiling()-1)/w.ceiling())
		}
	}
	ev.Msg("reenrich: round enqueued")
}

// reenrichPhase names the walk a round is on, for its log line.
func reenrichPhase(args ReenrichAllArgs) string {
	switch {
	case args.StaleWalk:
		return "stale"
	case args.Urgent == reenrichPhaseHot:
		return "hot_scope"
	case args.Urgent != "":
		return "band_" + args.Urgent
	case args.Corpus:
		return "corpus"
	}
	return "kev"
}

// converge ends a walk. The walk passed every finding behind the cutoff, but
// one enriched after it by a pod still on the old version (a rolling deploy)
// was never behind it, so the stored version is the authority. It is read
// only once the enrich queue has drained the walk's own jobs (each reads
// stale until it runs); until then the round re-checks later. Findings still
// stale are then walked by id, never the whole corpus again, at most
// reenrichMaxRestarts times; the pass is marked complete only with none left.
func (w *ReenrichWorker) converge(ctx context.Context, queue reenrichQueue, args ReenrichAllArgs, cutoff time.Time) (*ReenrichAllArgs, error) {
	logger := log.FromContext(ctx)
	if w.cache == nil {
		return nil, nil
	}
	if queue != nil && args.DrainWaits < reenrichMaxDrainWaits {
		depth, derr := queue.depth(ctx, reenrichDrainedDepth)
		if derr != nil || depth >= reenrichDrainedDepth {
			logger.Info().Int("queue_depth", depth).Int("drain_waits", args.DrainWaits).Err(derr).
				Msg("reenrich: walk converged; waiting for its enrich jobs to drain before counting stale findings")
			next := drainWait(args, cutoff)
			return &next, nil
		}
	}
	stale, err := w.cache.StaleLogic(ctx)
	if w.metrics != nil {
		w.metrics.ObserveStaleLogic(stale, err == nil)
	}
	if err != nil {
		return nil, fmt.Errorf("ReenrichWorker: %w", err)
	}
	if stale > 0 {
		if args.Restarts >= reenrichMaxRestarts {
			logger.Error().Int("stale", stale).Int("restarts", args.Restarts).
				Msg("reenrich: findings still carry an older logic version after every stale walk — corpus NOT fully reprocessed")
			return nil, nil
		}
		logger.Warn().Int("stale", stale).Int("restarts", args.Restarts).
			Msg("reenrich: walk converged but findings still carry an older logic version — walking those findings")
		next := nextRound(args, cutoff, false, "")
		next.StaleWalk, next.Restarts, next.Backfill = true, args.Restarts+1, ""
		return &next, nil
	}
	if next, done, err := w.convergeBackfill(ctx, args, cutoff); !done || err != nil {
		return next, err
	}
	logger.Info().Int("rounds", args.Round).Str("logic_version", enrichcache.Signature()).
		Msg("reenrich: full corpus pass complete — every open finding reprocessed")
	if err := w.cache.MarkFullPassComplete(ctx); err != nil {
		// The corpus IS converged; failing the job would replay the whole pass for
		// a bookkeeping error. The cost of not recording it is one redundant pass
		// on the next boot, which is safe.
		logger.Error().Err(err).Msg("reenrich: pass converged but recording the logic version failed")
	}
	return nil, nil
}

// drainWait is the round that re-checks a converged walk later: the same
// round, phase and cursor, one more drain wait, and no backpressure skip.
func drainWait(cur ReenrichAllArgs, cutoff time.Time) ReenrichAllArgs {
	return ReenrichAllArgs{
		Round: cur.Round, Skips: cur.Skips, Cutoff: cutoff.Unix(), Version: cur.Version, AfterID: cur.AfterID,
		Corpus: cur.Corpus, StaleWalk: cur.StaleWalk, Restarts: cur.Restarts, DrainWaits: cur.DrainWaits + 1,
		Urgent: cur.Urgent, Backfill: cur.Backfill,
	}
}

// nextRound is the continuation's args. A SKIPPED round keeps the round number and
// spends a skip instead: it enqueued nothing, so charging it to the round budget
// made backpressure — the mechanism that protects the worker from a deep enrich
// queue — the thing that aborted the pass part-way and left the new LogicVersion
// unapplied to the rest of the corpus. A productive round advances the round and
// resets the skip budget.
//
// lastID is the walk cursor to carry forward, and it is only meaningful on a
// productive round: a skipped round enqueued nothing, so it MUST keep the cursor
// it came in with or a whole page is silently skipped.
//
// The walk's phase (Corpus, StaleWalk) and its Restarts always carry: a
// dropped phase sent the corpus walk back to the known-exploited walk and its
// cursor to the start every other round, and a dropped Restarts let the
// stale walks repeat without bound.
func nextRound(cur ReenrichAllArgs, cutoff time.Time, skipped bool, lastID string) ReenrichAllArgs {
	if skipped {
		return ReenrichAllArgs{
			Round: cur.Round, Skips: cur.Skips + 1, Cutoff: cutoff.Unix(), Version: cur.Version, AfterID: cur.AfterID,
			Corpus: cur.Corpus, StaleWalk: cur.StaleWalk, Restarts: cur.Restarts, Urgent: cur.Urgent, Backfill: cur.Backfill,
		}
	}
	return ReenrichAllArgs{
		Round: cur.Round + 1, Cutoff: cutoff.Unix(), Version: cur.Version, AfterID: lastID,
		Corpus: cur.Corpus, StaleWalk: cur.StaleWalk, Restarts: cur.Restarts, Urgent: cur.Urgent, Backfill: cur.Backfill,
	}
}

// reenrichPriority ranks a version-bump pass below everything else enrich
// does: a fresh change (river.PriorityDefault) and the drift sweep
// (enrichSweepPriority), which re-scores findings whose graph context really
// moved. A pass only re-applies new scoring logic to unchanged findings, so it
// waits behind both, in River's fetch order and in each shard's page order.
// Like the drift sweep it is routine work, so it also cannot take the pending
// capacity reserved for fresh changes (enrichwork.shardLimits).
const reenrichPriority = enrichSweepPriority + 1

// reenrichPriorityFor is a round's priority. A known-exploited finding's stale
// band is the one a person acts on first: it waits only behind fresh changes,
// level with the drift sweep.
func reenrichPriorityFor(corpus bool) int {
	if !corpus {
		return enrichSweepPriority
	}
	return reenrichPriority
}

// reenrichInsertParams builds the per-finding InsertMany params for a round.
// Pulled out as its own pure function so the priority can be asserted on
// directly without needing a real river client in a test.
func reenrichInsertParams(ids []string, corpus bool) []river.InsertManyParams {
	opts := &river.InsertOpts{Priority: reenrichPriorityFor(corpus)}
	params := make([]river.InsertManyParams, 0, len(ids))
	for _, id := range ids {
		params = append(params, river.InsertManyParams{Args: EnrichArgs{FindingID: id}, InsertOpts: opts})
	}
	return params
}

// enqueue admits a round's findings and returns how many leading ids landed.
// A failed admission is logged rather than failing the round: the round keeps
// its cursor past only what landed, so the next round retries the rest.
func (w *ReenrichWorker) enqueue(ctx context.Context, queue reenrichQueue, ids []string, corpus bool) int {
	if queue == nil {
		log.FromContext(ctx).Error().Msg("reenrich: no river client in context")
		return 0
	}
	admitted, err := queue.admit(ctx, ids, corpus)
	if err != nil {
		log.FromContext(ctx).Error().Err(err).Int("batch", len(ids)).Int("admitted", admitted).
			Msg("reenrich: batch enqueue failed — the rest retry next round")
	}
	return admitted
}

// schedule queues the continuation after the pacing delay. A failure here ENDS the
// pass, so it is returned rather than swallowed: the corpus would silently stop
// converging part-way, which is the exact failure mode this whole mechanism exists to
// eliminate. The next worker boot re-triggers from the version watermark, which is
// the backstop.
func (w *ReenrichWorker) schedule(ctx context.Context, next ReenrichAllArgs) error {
	client, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if err != nil {
		return nil // no client (unit test) — nothing to schedule
	}
	if _, err := client.Insert(ctx, next,
		&river.InsertOpts{ScheduledAt: w.now().Add(reenrichRoundDelay)}); err != nil {
		return fmt.Errorf("schedule: %w", err)
	}
	return nil
}

// FullPassChecker reports whether the deployed enrichment logic differs from
// the one a full corpus pass last completed for. enrichcache.Service implements it.
type FullPassChecker interface {
	FullPassNeeded(ctx context.Context) (bool, string, error)
}

// insertReenrichIfIdle enqueues a first round (its args, $1) only when no round is
// already queued or running. River's UniqueOpts cannot help here: this runs at
// boot, before the client is started, so the insert is raw SQL — and a
// crashlooping worker would otherwise start a fresh pass per restart, each
// re-walking the whole corpus. The check and the insert are one statement but
// take no lock: a boot trigger and the periodic one (ReenrichTriggerWorker)
// landing in the same instant could both insert. The reenrich lane runs one
// round at a time, so the cost is a second chain sharing the lane until the
// first converges or the version moves; the periodic one only ever starts a
// stale walk, and it is 6 hours apart from itself.
const insertReenrichIfIdle = `
INSERT INTO river_job (kind, args, queue, state, max_attempts, priority)
SELECT 'reenrich_all', $1::jsonb, 'reenrich', 'available', 3, 1
WHERE NOT EXISTS (
    SELECT 1 FROM river_job
    WHERE kind = 'reenrich_all'
      AND state IN ('available', 'pending', 'running', 'retryable', 'scheduled')
)`

// bootRoundArgs is a new full pass's first round: no version, so it restarts
// against the deployed one (ReenrichWorker.round), and no cutoff, so it stamps now.
const bootRoundArgs = `{"round":0,"cutoff":0}`

// TriggerFullPassIfVersionChanged enqueues a full corpus re-enrichment when
// enrichment semantics have changed since the corpus was last fully processed. Call
// at worker boot, before starting the River client.
//
// A bump (enrichcache.Fields) invalidates the change-gate so a re-enrich
// RECOMPUTES, but nothing re-enqueues a finding whose asset never changed — this is
// the piece that makes sure the whole corpus actually gets requalified.
//
// Best-effort by design: a failure here must not stop the worker booting. A missed
// trigger costs a stale corpus until the next boot, which is the status quo; failing
// to boot costs everything.
func TriggerFullPassIfVersionChanged(ctx context.Context, pool *pgxpool.Pool, checker FullPassChecker) {
	logger := log.FromContext(ctx)
	if checker == nil {
		return
	}
	needed, last, err := checker.FullPassNeeded(ctx)
	if err != nil {
		// FullPassNeeded fails safe (reports true), so fall through and enqueue — a
		// redundant pass is recoverable, a skipped one is invisible.
		logger.Error().Err(err).Msg("reenrich: version check failed; enqueueing a pass anyway")
	}
	if !needed {
		logger.Debug().Str("logic_version", enrichcache.Signature()).
			Msg("reenrich: corpus already processed for this enrichment version")
		return
	}
	tag, err := pool.Exec(ctx, insertReenrichIfIdle, bootRoundArgs)
	if err != nil {
		logger.Error().Err(err).Msg("reenrich: boot enqueue failed; corpus stays on the previous enrichment version")
		return
	}
	if tag.RowsAffected() == 0 {
		logger.Info().Msg("reenrich: a full pass is already in progress; not starting another")
		return
	}
	logger.Warn().
		Str("from_version", last).Str("to_version", enrichcache.Signature()).
		Msg("reenrich: enrichment logic changed — full corpus pass started")
}
