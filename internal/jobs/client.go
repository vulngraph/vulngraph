package jobs

import (
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/belief"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/driftanalysis"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/intel"
	"github.com/vulngraph/vulngraph/internal/app/respond"
	"github.com/vulngraph/vulngraph/internal/app/supersede"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/distro"
	"github.com/vulngraph/vulngraph/internal/intel/updateinfo"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
	"github.com/vulngraph/vulngraph/internal/obs"
	"github.com/vulngraph/vulngraph/internal/scanner/imagevuln"
	"github.com/vulngraph/vulngraph/internal/worklimit"
)

const (
	queueSync       = "sync"
	queueEnrich     = "enrich"
	queueRespond    = "respond"
	queueCorrelate  = "correlate"
	queueAdjudicate = "adjudicate" // dedicated lane: the 20-min sweep must not block the respond queue
	queueDrift      = "drift"      // dedicated lane: LLM drift analysis must not wait behind the adjudicator sweep
	queueDangling   = "dangling"   // dedicated lane: the resolve sweep must not block enrich/correlate
	queueReenrich   = "reenrich"   // dedicated lane: full-pass rounds must not occupy an enrich slot
	// queueFeeds is the dedicated lane for low-urgency periodic feed refreshes
	// (domain_monitor, refresh_kev, refresh_epss). They must not share
	// queueRespond: its decide jobs run defaultRespondWorkers at a time unless
	// GRAPH_RESPOND_WORKERS raises that, so anything else riding that lane can
	// queue behind them indefinitely. None of these three
	// need respond's low latency; they need their own lane so a busy decide
	// backlog can't starve them (CLAUDE.md: "periodic work must never starve
	// agent runs").
	queueFeeds = "feeds"
	// queueAdvisories carries the advisory refreshes and the findings they
	// project: refresh_osv (with its prompt follow-ups), refresh_osv_malfeed,
	// refresh_distro_advisories, refresh_vm_vuln and refresh_base_images. All
	// are long bulk-class passes. On the enrich lane they shared a pool and a
	// memory budget with a re-score wave, which deferred them for hours, so
	// vulnerability data stopped moving. The sync preset consumes this lane.
	queueAdvisories = "advisories"
	// queueReenrichBulk carries the re-score wave's batches (enrichwork.
	// RescoreLane: rows admitted at enrichwork.RescorePriority or below), so a
	// logic-version re-score of the estate runs on its own workers and pool and
	// change-driven enrichment on queueEnrich never waits behind it.
	queueReenrichBulk = enrichwork.QueueRescore
	// queueGraph is the dedicated lane for the graph engine rebuild and the per-minute
	// saved-query tick. They must not ride the correlate queue, which has exactly
	// ONE worker by design (a whole-graph join at a time) and runs near
	// saturation.
	//
	// Correlate itself tolerates that — it is a steady background join. These
	// tenants cannot: graph_rebuild is what makes a topology change visible to
	// every graph query, and the saved-query tick is a per-MINUTE schedule,
	// so sitting behind a backlog would make the graph stale and turn "every minute" into "whenever correlate drains".
	queueGraph = "graph"
	// queueAlerts carries runtime alerts (runtime_alert.go): short jobs that
	// page a person, so they never wait behind a feed refresh or an enrich
	// backlog.
	queueAlerts = "alerts"
	// Image pulls and VM disk reads have separate lanes and bounded concurrency.
	queueContentScan = "content_scan"
	// graphWorkers = 2: graph_rebuild is unique-gated (see EngineRebuildArgs
	// InsertOpts) so at most one ever runs, and the second slot keeps the light
	// per-minute ticks from queuing behind a 2-4 minute rebuild.
	graphWorkers = 2
	// alertWorkers: each runtime alert is one Postgres read, one ClickHouse
	// read and a channel send; two let one slow webhook not hold up the next.
	alertWorkers = 2
	syncWorkers  = 20 // sync is I/O-bound (cloud APIs); most are fingerprint no-ops (Postgres read only).
	// enrichWorkers: sized against ClickHouse's memory limit and the worker
	// pod's own memory, which is the binding constraint here, not CPU. Step
	// back down if worker memory climbs toward its limit under sustained load.
	enrichWorkers = 10
	// defaultRespondWorkers is respond's concurrency when GRAPH_RESPOND_WORKERS is
	// unset. Decide jobs are LLM-bound; spend is bounded by the llmusage budget and
	// respondQueueMax, so more workers only drain the backlog faster.
	defaultRespondWorkers = 1
	correlateWorkers      = 1 // one whole-graph join at a time; never starves sync
	adjudicateWorkers     = 1 // one long (≤20m) adjudication sweep at a time, isolated from respond
	driftWorkers          = 1 // one LLM drift analysis at a time; spend is bounded by the llmusage budget
	danglingWorkers       = 1 // one dangling-finding resolve sweep at a time
	// feedsWorkers: domain_monitor/refresh_kev/refresh_epss are all-or-nothing
	// periodic ticks (hours to a day apart), not a queue that needs to drain
	// fast — one worker is plenty and keeps them from ever competing with each
	// other for the same external feed.
	feedsWorkers = 1
	// advisoriesWorkers: every advisory kind is a bulk-class heavy phase, and a
	// process admits one heavy phase at a time, so a second slot would only
	// hold a job waiting in admission. Each kind is a singleton, and two sync
	// tasks still run two different kinds at once.
	advisoriesWorkers = 1
	// reenrichBulkWorkers bounds the re-score wave on one process. Its batches
	// count against their own capacity class (worklimit.Rescore), never an
	// enrich slot.
	reenrichBulkWorkers = 2
	// reenrichWorkers: one full-pass round at a time. Rounds are sequential by
	// construction (each schedules the next), so concurrency here would only mean two
	// passes racing to enqueue the same stale findings — doubling enrich queue depth
	// against the pacing this design depends on.
	reenrichWorkers = 1
	// heavyScanWorkers serializes image pulls and extraction on the worker.
	heavyScanWorkers = 1

	// defaultSyncInterval is the fallback when SYNC_INTERVAL is unset. 2h gives
	// the enrichment/correlate/decide pipeline room to process between sync
	// waves without saturating ClickHouse.
	defaultSyncInterval = 2 * time.Hour

	// enqueueCheckInterval is how often EnqueueSyncsArgs' periodic TICK fires —
	// deliberately much shorter than defaultSyncInterval/SYNC_INTERVAL (the
	// backoff's own base, used only inside isDueForSync's comparison, see
	// enqueue.go). last_synced_at is stamped when a sync COMPLETES, not when
	// its tick fired, so checking at the same cadence as the backoff base would
	// silently stretch every connector's effective interval by however long its
	// sync plus queue wait took. Checking far more often than we ACT keeps that
	// timing slop small. Each tick also runs the AWS change probe
	// (enqueue_changes.go), so this interval is how often a CloudTrail write
	// can bring a sync forward: one cheap connector-list query and about one
	// LookupEvents call per AWS scope every 5 min.
	enqueueCheckInterval = 5 * time.Minute
	// defaultCorrelateInterval: the full whole-graph sweep, kept separate from
	// sync so it can be tuned independently. A completed sweep takes several
	// minutes end-to-end, so 30m leaves comfortable idle time between runs;
	// CorrelateArgs.InsertOpts bounds retries so a failing sweep can't overlap
	// the next one.
	defaultCorrelateInterval = 30 * time.Minute
	// defaultEnrichInterval triggers the backstop sweep every 15m. Startup
	// staggering, an existing singleton, finite-pass work and resource pressure
	// can delay completion; this interval is not a scoring freshness guarantee.
	defaultEnrichInterval = 15 * time.Minute
	// adjudicateInterval: the severity adjudication sweep. Every 30
	// min picks up newly-drifted high-band findings; the per-sweep cap and the
	// deterministic-agreement fast-path keep LLM spend bounded regardless of cadence.
	adjudicateInterval = 30 * time.Minute
	// kevInterval: CISA KEV catalog. Daily is sufficient — CISA publishes updates a
	// few times per week. The periodic re-applies the refreshed catalog to standing
	// findings and (via RunOnStart) runs on every boot; there is no full ingest-time
	// re-application path (the OSV worker only chains a KEV refresh for its own new
	// findings), so this sweep is the only thing that propagates newly-listed CVEs.
	kevInterval = 24 * time.Hour
	// osvInterval: package inventory vs OSV/GHSA. Daily scan of a large package inventory avoids
	// hammering the OSV batch API, which times out under an hourly cadence. This
	// periodic is the ONLY path that produces supply-chain findings — there is no
	// ingest-time OSV trigger; the Postgres scan cursor keeps boot re-runs cheap.
	osvInterval = 24 * time.Hour
	// distroAdvisoryInterval: ALAS / ELSA updateinfo. Vendors publish a few
	// advisories a day; the steady-state run is one conditional GET per
	// repository, so daily costs almost nothing and matches OSV's cadence.
	distroAdvisoryInterval = 24 * time.Hour
	// imageVulnInterval: container-image CVE sweep. Daily is well under
	// the 48h graph_edges freshness window, so the runs_package edges the
	// sweep writes stay traversable for the must-fix path between runs.
	imageVulnInterval = 24 * time.Hour
	// epssInterval: FIRST.org publishes EPSS once daily — no point refreshing more.
	epssInterval = 24 * time.Hour
	// sccInterval: GCP Security Command Center threat findings. Daily refresh
	// is appropriate; critical detections are handled in real-time by GCP.
	sccInterval = 24 * time.Hour
	// danglingInterval: the dangling-finding resolve sweep. Hourly —
	// each tick resolves at most danglingResolveMax orphans, so hourly drains a
	// large backlog in about a day and then no-ops down to whatever the deletion
	// path missed since. It is a backstop, not a live path, so cadence is not
	// latency-sensitive.
	danglingInterval = time.Hour

	// workerSoftStopTimeout gives an in-flight job a bounded window to finish
	// naturally after SIGTERM instead of instant hard-cancellation. Without
	// it, River's work context inherits the start context directly, so every
	// deploy's SIGTERM (not just a crash) kills every in-flight job — a
	// KEV/OSV/EPSS/SCC fetch, a dangling or correlate-partial run — no matter
	// how close to finishing. Most job kinds finish in low tens of seconds and
	// are exactly what this rescues. The whole shutdown must fit
	// deployment-worker.yaml's terminationGracePeriodSeconds — see
	// WorkerStopTimeout. Does NOT rescue a correlate full sweep (20 min) or
	// anything longer — still cancelled mid-deploy, and counted "cancelled",
	// not "error".
	workerSoftStopTimeout = 20 * time.Second
	// scannerSoftStopTimeout: same mechanism, sized to deployment-scanner.yaml's
	// terminationGracePeriodSeconds: 120. Volume reads beyond this margin are
	// cancelled and retried through River.
	scannerSoftStopTimeout = 100 * time.Second

	// hardStopDrain is how long Stop waits, after the soft-stop timeout has
	// cancelled the remaining jobs, for them to return and their completions
	// to be written.
	hardStopDrain = 10 * time.Second
	// WorkerStopTimeout and ScannerStopTimeout bound client.Stop in
	// cmd/graph. Stop returns at ITS deadline even if SoftStopTimeout has not
	// fired, so a shorter Stop deadline silently cuts the soft stop short (a 30s
	// Stop deadline cuts a 100s soft stop to 30s).
	//
	// Worker shutdown = WorkerStopTimeout (30s) + closing the graph engine/DB
	// pools: deployment-worker.yaml's grace period is 50s to cover it. The
	// correlate coalescer keeps nothing in process, so it adds no final flush.
	// TestShutdownFitsTerminationGracePeriod pins both charts to these.
	WorkerStopTimeout  = workerSoftStopTimeout + hardStopDrain
	ScannerStopTimeout = scannerSoftStopTimeout + hardStopDrain

	workerShutdownBudget  = WorkerStopTimeout
	scannerShutdownBudget = ScannerStopTimeout
)

// uniqueStates are the job states in which a connector sync counts as
// "already pending" — so overlapping sweeps don't double-enqueue it. River
// requires ByState to contain all of its required states; pending is one of
// them, so omitting it makes every unique insert fail at runtime.
var uniqueStates = []rivertype.JobState{
	rivertype.JobStatePending,
	rivertype.JobStateAvailable,
	rivertype.JobStateRunning,
	rivertype.JobStateRetryable,
	rivertype.JobStateScheduled,
}

// reindexerSchedule disables River's built-in reindexer on every electable client.
//
// River runs `REINDEX CONCURRENTLY` daily over several river_job indexes.
// `REINDEX CONCURRENTLY` interrupted by a deploy, spot eviction, or statement
// timeout — all routine here — leaves behind an INVALID `_ccnew` index that
// Postgres still maintains on every write but never uses for reads: a
// permanent write-amplification tax that re-litters on the next interrupted
// run. River deletes completed jobs on its own retention schedule, so these
// indexes never accumulate the long-lived dead tuples a reindex exists to
// reclaim in the first place.
//
// Disabling the reindexer is what keeps those artefacts from appearing at all;
// the underlying indexes are created by River's own migrations.
//
// Set on the worker client AND the scanner client: both are electable, and
// River runs maintenance services on whichever wins the election.
var reindexerSchedule = river.NeverSchedule()

// Deps are the services the workers need.
type Deps struct {
	// Capacity is shared with graph startup/recovery; nil leaves legacy admission.
	Capacity    *worklimit.Controller
	Connectors  *connector.Service
	Registry    *collect.Registry
	Assets      *asset.Service
	Findings    *finding.Service
	Checks      *checks.Registry
	Enrich      *enrich.Service
	EnrichCache EnrichCache
	// AlertCarriers names the root-cause finding carrying a package finding's
	// alerting (enrich.SupplyChainExposure); nil = every finding alerts itself.
	AlertCarriers AlertCarrier
	// EnrichMaxAge is the freshness backstop for the enrich change-gate;
	// zero uses defaultEnrichMaxAge. Set via ENRICH_MAX_AGE.
	EnrichMaxAge time.Duration
	// FullPass records which enrichment LogicVersion the corpus has been fully
	// processed for, so a version change triggers exactly one pass, and gates the
	// reenrich lane. Nil disables the full-pass mechanism entirely — correct for the
	// serve/scanner pods, which must not drive a corpus-wide re-enrichment.
	FullPass fullPassMarker
	// ReenrichPerMinute and ReenrichMaxPerMinute are the full pass's floor and
	// ceiling in findings per minute (REENRICH_FINDINGS_PER_MINUTE and _MAX);
	// zero uses the default.
	ReenrichPerMinute    int
	ReenrichMaxPerMinute int
	// Forget evaluates, per proven-complete collector scope, what deletion
	// enforcement WOULD forget. Nil disables the evaluation entirely —
	// correct for any pod that does not sync connectors, and the default until
	// the worker wires it.
	Forget   scopeForgetter
	Suppress *suppress.Service
	// Supersede carries a re-keyed finding's human state to the finding that
	// supersedes it (rekey_carry.go). Nil carries nothing.
	Supersede *supersede.Service
	// Notes purges expired notes. Nil leaves the purge a no-op.
	Notes NotePurger
	// Claims and ClaimTagKeys feed the hourly recheck of declared repo and team
	// claims; ClaimRecheckMax bounds a run (0 = defaultClaimRecheckMax). Nil
	// Claims leaves the recheck a no-op.
	Claims ClaimStore
	// ContextClaims applies what repos' context files say; nil leaves the sync a no-op.
	ContextClaims   ContextClaims
	ClaimTagKeys    []string
	ClaimRecheckMax int
	// CodeFix tracks the pull requests linked to findings (ADR 107); nil leaves it a no-op.
	CodeFix CodeFixTracker
	// Truths re-checks the truth cases (ADR 114) and BinaryVersion is the
	// version a run records; nil Truths leaves the re-check a no-op.
	Truths        TruthRechecker
	BinaryVersion string
	Respond       *respond.Service
	// StaleReasoning lists stale cached plans for the stale-reason sweep,
	// LLMBudget its reasoning budget check, and Reasoning says an LLM is
	// configured. Nil StaleReasoning, or Reasoning false, leaves the sweep a
	// no-op; nil LLMBudget means no budget to check.
	StaleReasoning StaleReasoning
	// QueuePriorities stamps the review-queue priority of pending decisions
	// recorded without one (a pre-00076 row, or one a supersede carried
	// from it), every stale-reason sweep. Optional.
	QueuePriorities QueuePriorityBackfill
	LLMBudget       LLMBudget
	Reasoning       bool
	// KEVFetcher, OSV and MalFeed are outbound feeds that are on by default.
	// Nil means switched off (feeds.go): the periodic is not scheduled, but
	// the worker stays registered and no-ops, because the OSV and image-vuln
	// workers enqueue KEV refreshes of their own.
	KEVFetcher KEVFetcher
	// KEVAdditions records each newly listed KEV CVE as a `kev.added` event.
	KEVAdditions KEVAdditionRecorder
	OSV          OSVQuerier
	// MalFeed is OSV's bulk malicious-packages feed (osv_malfeed.go) — a
	// separate, much-faster-cadence path than OSV above.
	MalFeed MalFeedQuerier
	// DistroAdvisories fetches the Amazon Linux / Oracle Linux updateinfo
	// feeds for DistroAdvisorySources (Feeds.DistroAdvisorySources). Nil, or
	// no sources, means both distro feeds are switched off.
	DistroAdvisories      DistroAdvisoryFetcher
	DistroAdvisorySources []updateinfo.Source
	NodeAdvisories        NodeAdvisoryFetcher
	// EPSSFetcher + EPSSCache refresh the in-memory EPSS catalog. Nil
	// disables the feed (worker/periodic not registered).
	EPSSFetcher EPSSFetcher
	EPSSCache   EPSSCache
	// SCC pulls GCP Security Command Center threat findings. Nil disables the
	// feed (e.g. SCC_ORG_ID unset), so the worker/periodic aren't registered.
	SCC       SCCFetcher
	Correlate Correlator
	// ScanWorkerDisabled delegates VM volume reads to the isolated scanner.
	ScanWorkerDisabled bool
	// SyncInterval overrides how often the reconciliation sweep runs. Zero uses
	// defaultSyncInterval (2h). Set via SYNC_INTERVAL env var.
	SyncInterval time.Duration
	// CorrelateInterval overrides the correlate cadence. Zero uses
	// defaultCorrelateInterval (30m). Set via CORRELATE_INTERVAL env var.
	CorrelateInterval time.Duration
	// EnrichInterval overrides the backstop sweep cadence. Zero uses
	// defaultEnrichInterval (15m). Set via
	// ENRICH_INTERVAL env var. Prompt enrichment happens ingest-time (sync worker)
	// and post-correlate; this sweep is a backstop only.
	EnrichInterval time.Duration
	// PostCorrelateEnrich enables post-correlate cache invalidation so that
	// findings on internet-exposed assets are re-scored after each topology sweep.
	// All three must be non-nil to activate; nil fields disable the feature.
	ExposedAssets          AssetExposer
	ExposedFindings        FindingsByResource
	EnrichCacheInvalidator EnrichCacheInvalidator
	// GraphContext supplies graph-derived inputs (IsExposed, PrivescBucket) for
	// the enrichment fingerprint. Nil disables graph context in fingerprint.
	GraphContext   GraphContextProvider
	BaseImageReach enrich.ReachProvider
	// EngineRefresh keeps this process's graph current (engineRefreshLoop) and
	// serves a tracked refresh's graph stage. Nil: this process holds no graph.
	EngineRefresh *EngineRefresher
	// GraphRefresh is the graph_refresh_requests counter a correlate sweep
	// increments for every graph engine, in this process or another. Nil
	// disables the request (no engine anywhere follows it).
	GraphRefresh GraphRefreshCounter
	// LoadSet records correlation sweeps against the graph load-set marker, so
	// the graph engine sync can skip reading a load set no writer changed. Nil
	// disables recording; the sync closure must then not gate on the marker.
	LoadSet LoadSetStreams
	// Intel drives domain squatting / phishing domain monitoring. Nil disables
	// DomainMonitorWorker registration.
	Intel *intel.Service
	// Notify dispatches outbound alerts (Slack). Nil disables finding-alert
	// dispatch in the enrich worker.
	Notify AlertDispatcher
	// RuntimeAlerts sends runtime alerts (ADR 103). Nil leaves their jobs
	// failing and the sweep idle.
	RuntimeAlerts RuntimeAlertSender
	// SavedQueries runs scheduled Cypher detections. Nil disables the
	// SavedQueryWorker + its per-minute schedule tick.
	SavedQueries SavedQueryScheduler
	// Metrics instruments every job with a span + run/duration metric via a global
	// River middleware. Nil disables job instrumentation (spans/metrics off).
	Metrics *obs.Metrics
	// ImageVuln resolves container images to CVEs (internal/scanner/imagevuln).
	// Nil disables the ImageVulnWorker + its daily sweep — the default
	// until an ImageSource is configured (a live registry puller / mounted rootfs).
	ImageVuln ImageVulnScanner
	// ImageExecutables stores each scanned image's executable set for runtime
	// drift detection (runtimeevent.CHRepo). Nil records none, so drift is
	// unknown for every image.
	ImageExecutables ImageExecutablesRecorder
	// BaseImageCatalogue is the replacement-base catalogue the base-image
	// root-cause findings propose from (imagevuln.LoadCatalogue). The zero value
	// proposes only the bases derived from the lifecycle table.
	BaseImageCatalogue imagevuln.Catalogue
	// Adjudicator runs the severity adjudication sweep.
	// Nil disables the AdjudicateWorker + its periodic tick — the default posture
	// until ADJUDICATOR_ENABLED wires a *belief.Adjudicator, because it spends LLM
	// budget. Requires Respond (context assembly) and Findings to be set.
	Adjudicator *belief.Adjudicator
	// DriftAnalysis runs the drift sweep and per-batch analysis. Nil, or a
	// service whose Enabled() is false, registers no worker and no periodic:
	// the default until DRIFT_ANALYSIS_ENABLED wires an analyst.
	DriftAnalysis *driftanalysis.Service
	// DiskScan wires the agentless VM disk scan: the plan and sweep workers and,
	// when ScanWorkerDisabled is false, the volume
	// worker. Nil leaves disk scanning off and unscheduled.
	DiskScan *DiskScanDeps
	// InventorySources are package-inventory sources applied after every
	// connector sync, beside the disk scan's own (see InventorySource).
	InventorySources []InventorySource
	// InventoryAdvisory is the advisory sources the inventory overlay judges
	// CVE-matchability against: the value the collectors were built with.
	InventoryAdvisory distro.Sources
	// CIAccessPending exposes the registered CIAccess correlate rule's unmatched
	// AWS role targets so the correlate worker can enqueue a
	// verify_ci_role job for each after every full sweep. Nil disables the
	// enqueue (e.g. the CIAccess rule isn't registered in this deployment).
	CIAccessPending PendingCIVerifier
	// CostCollect pulls AWS Cost Explorer data per AWS connector. Its Enabled
	// flag carries COST_COLLECT_DISABLED / OFFLINE_MODE; nil (a pod that never
	// wires it) leaves the job a no-op.
	CostCollect *CostCollectDeps
	// Lanes are the queues this process consumes (GRAPH_LANES). The zero value
	// is every lane, today's single-worker topology.
	Lanes Lanes
	// ScoredLines folds the enrich worker's finding_scored lines (NewScoredLines).
	// The process runs its Run and calls its Flush after the client stops. Nil
	// logs one line per run per scored page.
	ScoredLines *ScoredLines
	// RespondWorkers is the respond queue's concurrency (GRAPH_RESPOND_WORKERS).
	// Zero is defaultRespondWorkers.
	RespondWorkers int
	// LiveAWS makes real-time AWS API calls (IAM GetRole, …) using a connector's
	// stored credentials — shared with the MCP/chat live-read tools. Required for
	// VerifyCIRoleWorker; nil disables VerifyCIRoleWorker registration.
	LiveAWS liveRoleGetter
}

// NewClient builds the River client with both workers registered and the
// periodic reconciliation sweep scheduled.
func NewClient(pool *pgxpool.Pool, deps Deps) (*river.Client[pgx.Tx], error) {
	workers, rescueOnly := newWorkerRegistry(pool, deps)

	// An electable client registers the full periodic schedule, built from a
	// deps-free config so the isolated scanner client (NewScanClient) can register
	// the IDENTICAL set. River runs the periodic enqueuer only on the elected
	// leader, so every electable client must carry the schedule: with it on only
	// one, whenever the other won the election nothing would be enqueued, silently
	// darkening correlate/enrich/adjudicate/etc. until a restart. A client whose
	// GRAPH_LANES leave out the control lanes is not electable and carries none.
	lanes, err := deps.Lanes.clientConfig(rescueOnly, deps.periodicConfig())
	if err != nil {
		return nil, fmt.Errorf("NewClient: %w", err)
	}

	if err := applyRespondWorkers(lanes.queues, deps.RespondWorkers); err != nil {
		return nil, fmt.Errorf("NewClient: %w", err)
	}

	// The lane lease is outermost: a job waiting for admission keeps its lane,
	// and one whose lane another process holds snoozes before it is admitted.
	middleware := append([]rivertype.Middleware{newLeaseMiddleware(pool)},
		WorkerMiddleware(deps.Capacity, deps.Metrics, enrichwork.NewRepo(pool))...)
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{
		RescueStuckJobsAfter:   capacityRescueAfter,
		Queues:                 lanes.queues,
		Workers:                workers,
		ErrorHandler:           jobErrorLogger{},
		LeaderElectionDisabled: lanes.leaderElectionDisabled,
		PeriodicJobs:           lanes.periodic,
		Middleware:             middleware,
		ReindexerSchedule:      reindexerSchedule,
		SoftStopTimeout:        workerSoftStopTimeout,
	})
	if err != nil {
		return nil, fmt.Errorf("NewClient: %w", err)
	}
	return client, nil
}

// newWorkerRegistry registers every worker this pod can really run and returns
// the registry plus the kinds it can NOT run (filled in as rescue-only). The
// split exists so the queue derivation and its guard test see exactly the same
// registration decisions the client does.
func newWorkerRegistry(pool *pgxpool.Pool, deps Deps) (*river.Workers, map[string]bool) {
	workers := river.NewWorkers()
	registerRealWorkers(workers, pool, deps)
	// Kinds this pod doesn't work (scan when ScanWorkerDisabled, nil-dep
	// conditionals) must still be known to its rescuer — see rescue.go. The set it
	// returns is also what decides which queues this pod consumes.
	return workers, addRescueOnlyWorkers(workers)
}

// registerRealWorkers adds every worker this pod can REALLY run, and nothing else.
// Split out from newWorkerRegistry so the queue guards can read the real registry
// before the rescue-only fill-in blurs the two together (see newPod in
// queue_registration_test.go).
func registerRealWorkers(workers *river.Workers, pool *pgxpool.Pool, deps Deps) {
	runs := changeRunsFor(pool)
	scopeRuns, budget := scopeRunsFor(pool), rateBudgetFor(pool)
	river.AddWorker(workers, &SyncWorker{
		pool: pool, connectors: deps.Connectors, registry: deps.Registry, assets: deps.Assets,
		findings: deps.Findings, checks: deps.Checks, metrics: deps.Metrics,
		forget: deps.Forget, suppressions: suppressionCarrier(deps.Suppress),
		inventory: deps.inventoryOverlay(), pending: newCorrelatePendingRepo(pool), runs: runs,
		alerts: alertCarrierFor(deps.EnrichCache), scopeRuns: scopeRuns,
	})
	river.AddWorker(workers, &SyncScopeWorker{connectors: deps.Connectors, registry: deps.Registry,
		runs: scopeRuns, budget: budget, jobs: riverScopeJobs, now: time.Now})
	// baseSyncInterval mirrors buildPeriodicJobs' own SYNC_INTERVAL-or-default
	// fallback, so an operator override scales EnqueueWorker's backoff schedule
	// too, not just the periodic tick's own interval.
	baseSyncInterval := deps.SyncInterval
	if baseSyncInterval <= 0 {
		baseSyncInterval = defaultSyncInterval
	}
	river.AddWorker(workers, &EnqueueWorker{connectors: deps.Connectors, baseSyncInterval: baseSyncInterval,
		probe: awsProber(deps.Registry), metrics: deps.Metrics})
	river.AddWorker(workers, &DiscoverAWSOrgsWorker{orgs: deps.Connectors})
	if deps.Findings != nil {
		watchResolvedPeers(deps.Findings)
	}
	registerEnrichmentWorkers(workers, pool, &EnrichWorker{
		enrich: deps.Enrich, findings: newEnrichFindingFetcher(deps.Findings), suppress: deps.Suppress,
		cache: deps.EnrichCache, maxAge: deps.EnrichMaxAge,
		graph: deps.GraphContext, now: time.Now, notify: noticeDeliverer(deps.Notify),
		carriers: deps.AlertCarriers, sweep: correlationSweep(deps.Assets), coverage: repoSBOMCoverage(deps.Assets),
		metrics: deps.Metrics, scored: deps.ScoredLines,
	}, deps.Findings)
	// metrics is not optional in practice: without it recordSweepPhase silently
	// no-ops and the sweep-effectiveness signal — the whole point of which is that
	// a sustained high scanned count with zero resolutions must be alertable
	// rather than buried in a log line — never reaches /metrics. Instrumentation
	// that is wired everywhere except its constructor is indistinguishable from no
	// instrumentation, which is the failure this metric exists to catch.
	river.AddWorker(workers, &DanglingSweepWorker{findings: deps.Findings, assets: deps.Assets, metrics: deps.Metrics})
	river.AddWorker(workers, &InventoryRetirementWorker{proofs: deps.Connectors, assets: deps.Assets, findings: deps.Findings})
	river.AddWorker(workers, &OptimizeAssetsWorker{assets: deps.Assets})
	river.AddWorker(workers, &RespondWorker{
		respond: deps.Respond, findings: decideFindings(deps.Findings), suppress: decideSuppressions(deps.Suppress),
	})
	// Always registered: the periodic is unconditional, and the sweep no-ops
	// without an LLM or a stale-plan reader.
	river.AddWorker(workers, &StaleReasonSweepWorker{
		stale: deps.StaleReasoning, budget: deps.LLMBudget, reasoning: deps.Reasoning, queue: riverDecideQueue,
		priorities: deps.QueuePriorities,
		decide:     &RespondWorker{findings: decideFindings(deps.Findings), suppress: decideSuppressions(deps.Suppress)},
	})
	river.AddWorker(workers, &KEVWorker{fetcher: deps.KEVFetcher, findings: deps.Findings, additions: deps.KEVAdditions})
	depReaders := newDepartureReaders(deps)
	rekey := rekeyCarryFor(deps)
	river.AddWorker(workers, &OSVWorker{querier: deps.OSV, assets: deps.Assets, findings: deps.Findings, pool: pool, scanned: scannedStoreFor(pool), departures: depReaders, rekey: rekey})
	river.AddWorker(workers, &VMVulnWorker{assets: deps.Assets, findings: deps.Findings, deletions: depReaders.deletions, rekey: rekey})
	river.AddWorker(workers, &BaseImageWorker{
		assets: deps.Assets, findings: deps.Findings,
		catalogue: deps.BaseImageCatalogue, metrics: deps.Metrics, deletions: depReaders.deletions, reach: deps.BaseImageReach,
	})
	river.AddWorker(workers, &MalFeedWorker{querier: deps.MalFeed, assets: deps.Assets, findings: deps.Findings, pool: pool, metrics: deps.Metrics})
	river.AddWorker(workers, &DistroAdvisoryWorker{fetcher: deps.DistroAdvisories, node: deps.NodeAdvisories, sources: deps.DistroAdvisorySources, assets: deps.Assets, findings: deps.Findings, departures: depReaders, rekey: rekey})
	river.AddWorker(workers, &CorrelateWorker{
		correlate:     deps.Correlate,
		assets:        deps.ExposedAssets,
		findings:      deps.ExposedFindings,
		enrichCache:   deps.EnrichCacheInvalidator,
		refresh:       graphRefreshRequest(deps),
		loadSet:       deps.LoadSet,
		findingsList:  deps.Findings,
		derivedAssets: deps.Assets,
		ciAccess:      deps.CIAccessPending,
		metrics:       deps.Metrics,
		runs:          runs,
	})
	if deps.LiveAWS != nil && deps.Connectors != nil && deps.Assets != nil && deps.Findings != nil {
		river.AddWorker(workers, NewVerifyCIRoleWorker(deps.LiveAWS, deps.Connectors, deps.Assets, deps.Findings))
	}
	if deps.EngineRefresh != nil {
		deps.EngineRefresh.measureVisibility(deps.Metrics, runs)
	}
	river.AddWorker(workers, &EngineRebuildWorker{refresh: trackedEngineRefresh(deps.EngineRefresh)})
	// Always registered, like the dangling sweep: the periodic is unconditional.
	river.AddWorker(workers, &SuppressionExpiryWorker{
		suppressions: expiringSuppressions(deps.Suppress), notify: noticeDeliverer(deps.Notify),
	})
	river.AddWorker(workers, &NotePurgeWorker{notes: deps.Notes})
	// Always registered: the periodic is unconditional, and a switched-off
	// collection only records that it is off.
	river.AddWorker(workers, &CostCollectWorker{deps: deps.CostCollect, metrics: deps.Metrics})
	var (
		claimAssets   ClaimAssets   // a nil *asset.Service must not become a non-nil interface
		claimAccounts ClaimAccounts // likewise
		claimFindings ClaimFindings // likewise
	)
	if deps.Assets != nil {
		claimAssets, claimAccounts = deps.Assets, deps.Assets
	}
	if deps.Findings != nil {
		claimFindings = deps.Findings
	}
	var rollup IaCRollupRefresher
	if deps.Assets != nil {
		rollup = deps.Assets
	}
	river.AddWorker(workers, &AccountIaCRollupWorker{rollup: rollup})
	var contextRepos ContextRepos // a nil *asset.Service must not become a non-nil interface
	if deps.Assets != nil {
		contextRepos = deps.Assets
	}
	river.AddWorker(workers, NewNoteContextSyncWorker(deps.ContextClaims, contextRepos))
	river.AddWorker(workers, NewNoteClaimRecheckWorker(deps.Claims, claimAssets, claimAccounts, claimFindings, deps.ClaimTagKeys, deps.ClaimRecheckMax))
	river.AddWorker(workers, NewCodeFixTrackWorker(deps.CodeFix))
	var truthMetrics TruthCaseObserver // a nil *obs.Metrics must not become a non-nil interface
	if deps.Metrics != nil {
		truthMetrics = deps.Metrics
	}
	var truthSweeps SweepClock // likewise for a nil *asset.Service
	if deps.Assets != nil {
		truthSweeps = deps.Assets
	}
	river.AddWorker(workers, NewTruthRecheckWorker(deps.Truths, truthSweeps, deps.BinaryVersion, truthMetrics))
	// Always registered: the sweep periodic is unconditional.
	river.AddWorker(workers, &RuntimeAlertWorker{alerts: deps.RuntimeAlerts})
	river.AddWorker(workers, &RuntimeAlertSweepWorker{alerts: deps.RuntimeAlerts, inserts: riverRuntimeAlertInserter{}})
	if deps.FullPass != nil {
		// Gated on the same dep the reenrich lane is: a pod that must not drive a
		// corpus-wide re-enrichment must not consume the lane either, and
		// consumedQueues derives the lane from this registration.
		var reenrichMetrics ReenrichObserver // a nil *obs.Metrics must not become a non-nil interface
		if deps.Metrics != nil {
			reenrichMetrics = deps.Metrics
		}
		var backfill fieldBackfiller // a pod without the enrich service cannot backfill
		if deps.Enrich != nil {
			backfill = &backfillRunner{findings: deps.Findings, enrich: deps.Enrich, cache: deps.FullPass}
		}
		river.AddWorker(workers, &ReenrichWorker{findings: deps.Findings, cache: deps.FullPass, backfill: backfill,
			perMinute: deps.ReenrichPerMinute, maxPerMinute: deps.ReenrichMaxPerMinute, metrics: reenrichMetrics})
		river.AddWorker(workers, newReenrichTriggerWorker(pool, deps.FullPass))
	}
	if deps.SCC != nil {
		river.AddWorker(workers, &SCCWorker{
			fetcher: deps.SCC, findings: deps.Findings,
			gceResolver: newGCEIDResolver(deps.Assets), closer: deps.Findings,
		})
	}
	if deps.EPSSFetcher != nil && deps.EPSSCache != nil {
		river.AddWorker(workers, &EPSSWorker{fetcher: deps.EPSSFetcher, cache: deps.EPSSCache})
	}
	if deps.Intel != nil {
		river.AddWorker(workers, &DomainMonitorWorker{intel: deps.Intel})
	}
	if deps.SavedQueries != nil {
		river.AddWorker(workers, &SavedQueryWorker{queries: deps.SavedQueries})
	}
	if deps.ImageVuln != nil {
		river.AddWorker(workers, &ImageVulnWorker{
			scanner: deps.ImageVuln, images: deps.Assets, assets: deps.Assets, findings: deps.Findings,
			cursor:       newImageScanCursor(pool), // per-image scan cursor (image_scan_state)
			extractCache: newImageExtractPruner(pool),
			bases:        deps.Assets,
			edges:        deps.Assets,
			execs:        deps.ImageExecutables,
			rekey:        rekeyCarryFor(deps),
		})
	}
	if deps.driftAnalysisOn() {
		river.AddWorker(workers, &DriftSweepWorker{svc: deps.DriftAnalysis, inserts: riverDriftInserter{}})
		river.AddWorker(workers, &DriftAnalyzeWorker{svc: deps.DriftAnalysis})
	}
	addDiskScanWorkers(workers, deps.DiskScan, deps.Assets, !deps.ScanWorkerDisabled)
	if deps.Adjudicator != nil {
		river.AddWorker(workers, &AdjudicateWorker{
			findings:     deps.Findings,
			assembler:    deps.Respond,
			publicAccess: assetPublicAccess{assets: deps.Assets},
			exposedEdge:  deps.Assets,
			adjudicator:  deps.Adjudicator,
			metrics:      deps.Metrics,
		})
	}
}

// NewScanClient runs the isolated VM disk-volume worker.
// The scanner is electable as River leader like any queue-consuming client,
// and the leader is the only pod that enqueues periodics — so it registers the
// SAME full periodic schedule (buildPeriodicJobs) as the worker. Otherwise a
// scanner-as-leader would enqueue nothing and darken every worker sweep. It
// still executes only scan jobs; the other periodics it enqueues run on the
// worker pod (which consumes those queues).
func NewScanClient(pool *pgxpool.Pool, deps ScanDeps, cfg PeriodicConfig) (*river.Client[pgx.Tx], error) {
	workers, rescueOnly := newScanWorkerRegistry(deps)
	// Same guard + middleware shape as NewClient (worker.go's client): a nil
	// Metrics leaves this pod's River client uninstrumented exactly as before,
	// rather than changing behavior for callers that don't pass one. Placed
	// before PeriodicJobs, not between it and ReindexerSchedule: that pair
	// stays textually adjacent on purpose —
	// TestEveryQueueConsumingClientDisablesTheReindexer's mutation fixture
	// matches the exact text "PeriodicJobs:         buildPeriodicJobs(cfg),\n\t\tReindexerSchedule:    reindexerSchedule,\n"
	// here and requires it unbroken to cover THIS client. NewClient is not a
	// counter-example proving the adjacency unnecessary (even though
	// NewClient's own Middleware sits between the same two field NAMES): its
	// PeriodicJobs line reads `PeriodicJobs: periodic,` — different source
	// text — so it was never matched by, or covered by, this same fixture in
	// the first place, adjacent or not. The constraint is real for THIS
	// function's exact spelling; splitting this pair (even just to insert a
	// field alphabetically) would make the fixture's Old text fail to match
	// and silently stop this guard covering this client, the same class of
	// "a regex over the source text broke the moment the code reshuffled" gap
	// this file's other guards (see the AST-based ones in cmd/graph) exist to
	// avoid — a plain string match here is the deliberately cheaper exception.
	var middleware []rivertype.Middleware
	if deps.Metrics != nil {
		middleware = append(middleware, &obsMiddleware{m: deps.Metrics})
	}
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{
		RescueStuckJobsAfter: capacityRescueAfter,
		Queues:               consumedQueues(rescueOnly), // one disk-volume job at a time
		Workers:              workers,
		ErrorHandler:         jobErrorLogger{},
		Middleware:           middleware,
		PeriodicJobs:         buildPeriodicJobs(cfg),
		ReindexerSchedule:    reindexerSchedule,
		SoftStopTimeout:      scannerSoftStopTimeout,
	})
	if err != nil {
		return nil, fmt.Errorf("NewScanClient: %w", err)
	}
	return client, nil
}

// correlationSweep returns nil, not a typed nil, when no asset service is
// wired. The marker read is sticky (stickyCorrelation), so a failed read keeps
// the last state the fingerprint hashed.
func correlationSweep(assets *asset.Service) CorrelationSweep {
	if assets == nil {
		return nil
	}
	return &stickyCorrelation{src: assets}
}
