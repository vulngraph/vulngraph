// Package jobs holds the River background workers: the periodic enqueuer that
// fans out per-connector syncs, and the sync worker that runs one connector's
// collector and ingests the result.
package jobs

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/ciem"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/forget"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/collect/aws"
	"github.com/vulngraph/vulngraph/internal/obs"
	"github.com/vulngraph/vulngraph/internal/worklimit"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// SyncConnectorArgs runs a full sync of one connector.
type SyncConnectorArgs struct {
	// Receipt is excluded from the River unique key: an agent must contend with scheduled full syncs.
	ConnectorReceipt    bool                     `json:"connector_receipt,omitempty"`
	ConnectorID         string                   `json:"connector_id" river:"unique"`
	TrackRefresh        bool                     `json:"track_refresh,omitempty" river:"unique"`
	SecurityGroupChange *aws.SecurityGroupChange `json:"security_group_change,omitempty" river:"unique"`
	// ChangedAt is the unix milliseconds of the earliest CloudTrail write a
	// change probe found since the last read, 0 when no probe asked for this
	// sync, and ChangedScopes the scopes it found written, which the sync
	// reads first. Not part of the unique key: a queued sync absorbs a later
	// probe's request and keeps its own, earlier, change.
	ChangedAt     int64    `json:"changed_at,omitempty"`
	ChangedScopes []string `json:"changed_scopes,omitempty"`
	// Trigger is what asked for the sync (syncTrigger*), for its logs and its
	// change origin. Not part of the unique key: a queued sync absorbs a later
	// request and keeps its own trigger.
	Trigger string `json:"trigger,omitempty"`
}

func (SyncConnectorArgs) Kind() string { return "sync_connector" }

// InsertOpts keeps the job in the sync queue and unique while queued/running,
// so overlapping schedules can't double-sync one connector. MaxAttempts is
// capped low so a failing connector retries only a couple of times before
// waiting for the next periodic sweep — a failed sync resets SyncStreak to 0
// (see cleanNoOp), so that next check (EnqueueWorker's own tick, every
// enqueueCheckInterval) finds it due again at base cadence — instead of
// hammering the shared workers for River's default 25 attempts. Permanent
// failures are cancelled outright in Work (see collect.ErrPermanent).
func (SyncConnectorArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       queueSync,
		MaxAttempts: 3,
		UniqueOpts:  river.UniqueOpts{ByArgs: true, ByState: uniqueStates},
	}
}

// scopeForgetter evaluates what deletion enforcement WOULD forget for the
// scopes a sweep proved it enumerated completely. Injected so sync.go
// does not import the forget domain, and nil-able because a pod without it must
// sync exactly as before.
//
// It is handed the sweep's own facts and nothing else — in particular NOT the
// collected asset set: the decision is taken against what STORAGE holds, and
// re-deriving that from the sweep in memory is how a partial collection would
// talk itself into a deletion.
type scopeForgetter interface {
	Evaluate(ctx context.Context, sw forget.Sweep) (int, error)
}

// SyncWorker collects a connector's inventory, ingests it, runs CSPM checks
// over what was collected, and records the findings. The outcome is always
// recorded on the connector, success or failure.
type SyncWorker struct {
	river.WorkerDefaults[SyncConnectorArgs]
	pool       *pgxpool.Pool
	connectors *connector.Service
	registry   *collect.Registry
	assets     *asset.Service
	findings   *finding.Service
	checks     *checks.Registry
	metrics    *obs.Metrics   // nil when metrics are disabled
	forget     scopeForgetter // nil when the deletion evaluation is disabled
	// suppressions carries a suppression across a check split (sync_supersede.go);
	// nil disables the carry.
	suppressions SuppressionCarrier
	// inventory applies package-inventory sources outside the collectors (disk
	// scan, later a customer's agent); nil applies none (sync_diskscan.go).
	inventory *inventoryOverlay
	// pending records changed assets for the correlate coalescer; nil records
	// none.
	pending correlateInvalidations
	// runs records the run's change origin for the stages after it; nil
	// records none.
	runs changeRunStore
	// alerts carries a re-keyed resource's findings' alert episodes
	// (sync_moved.go); nil carries none.
	alerts alertStateCarrier
	// scopeRuns splits a sync into per-scope jobs (sync_scope_run.go); nil
	// syncs every connector in one job. A single-job sync draws on no rate
	// budget: only parallel scope jobs share one (SyncScopeWorker).
	scopeRuns scopeRunStore
}

// Timeout overrides River's default 1-minute timeout. Large AWS accounts with
// thousands of resources take 5-10 min to collect; GCP with many projects
// similarly. The last syncWriteReserve of it is kept for the write phase:
// collection stops earlier (see collectWithinBudget).
func (SyncWorker) Timeout(_ *river.Job[SyncConnectorArgs]) time.Duration {
	return syncJobTimeout
}

func (w *SyncWorker) Work(ctx context.Context, job *river.Job[SyncConnectorArgs]) error {
	runID, attempt := syncRun(job)
	// Every line under the sync names the run, its callees' included.
	ctx = log.WithSyncRun(ctx, runID)
	logger := log.FromContext(ctx).With().Str("trigger", syncTrigger(job.Args)).Logger()
	start := time.Now()

	c, err := w.connectors.Get(ctx, job.Args.ConnectorID)
	if err != nil {
		return fmt.Errorf("Work: load connector: %w", err)
	}
	logger = logger.With().Str("connector_type", string(c.Type)).Logger()

	// A connector disabled after this job was enqueued must not run — cancel
	// rather than sync, so disabled accounts can't occupy the shared workers.
	if !c.Enabled {
		return river.JobCancel(fmt.Errorf("Work: connector %s is disabled", c.ID))
	}

	// An aws_org connector is reconciled by DiscoverAWSOrgsArgs; recording a
	// "no collector" error here would overwrite its discovery status.
	if c.Type == connector.TypeAWSOrg {
		return river.JobCancel(fmt.Errorf("Work: connector %s is an aws_org connector; discovery syncs it", c.ID))
	}

	// Full inventories and distinct rule hints have separate durable jobs. Serialize
	// reads and writes for AWS connectors so an older observation cannot
	// publish after a newer one. A contending job leaves its River slot on snooze.
	if c.Type == connector.TypeAWS && (w.pool != nil || c.Config["event_queue_name"] != "" || job.Args.SecurityGroupChange != nil) {
		if w.pool == nil {
			return errors.New("AWS event sync requires a database pool")
		}
		tx, err := w.pool.Begin(ctx)
		if err != nil {
			return fmt.Errorf("start AWS sync guard: %w", err)
		}
		defer func() {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = tx.Rollback(cleanup)
		}()
		// The guarded sync uses other pool connections for its writes. Leave
		// at least one free of long-lived guards even on small worker pools.
		stats := w.pool.Stat()
		if stats.MaxConns() < 2 {
			return errors.New("AWS sync requires at least two worker pool connections")
		}
		if stats.AcquiredConns() >= stats.MaxConns() {
			return river.JobSnooze(5 * time.Second)
		}
		var acquired bool
		if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(hashtextextended($1, 0))", "aws-rule-sync:"+c.ID).Scan(&acquired); err != nil {
			return fmt.Errorf("acquire AWS sync guard: %w", err)
		}
		if !acquired {
			return river.JobSnooze(5 * time.Second)
		}
		c, err = w.connectors.Get(ctx, c.ID)
		if err != nil {
			return fmt.Errorf("reload guarded AWS connector: %w", err)
		}
		if !c.Enabled || (job.Args.SecurityGroupChange != nil && !job.Args.TrackRefresh && c.Config["event_queue_name"] == "") {
			return river.JobCancel(errors.New("AWS event connector disabled"))
		}
	}
	if !w.resumesScopeRun(ctx, job, c.ID) {
		logger.Info().Str("connector_id", c.ID).Int("attempt", attempt).Msg("connector sync started")
	}
	collector, err := w.registry.For(c.Type)
	if err != nil {
		// No collector for this type yet — record it and stop. Retrying won't help.
		// cleanNoOp=false, partial=false explicitly: res/skipped/res.Partial don't
		// exist yet at this point in the function, so there is nothing to compute
		// either from.
		if recErr := recordSync(ctx, w.connectors, c.ID, err, false, false); recErr != nil {
			logger.Error().Err(recErr).Msg("record sync failed")
		}
		return river.JobCancel(err)
	}

	if job.Args.SecurityGroupChange != nil {
		if snooze := w.waitForScopeRun(ctx, c.ID); snooze != nil {
			return snooze
		}
		if err := w.refreshSecurityGroup(ctx, c, collector, *job.Args.SecurityGroupChange); err != nil {
			return err
		}
		ids := []string{job.Args.SecurityGroupChange.GroupID}
		if job.Args.TrackRefresh {
			return queueRefreshStage(ctx, CorrelateArgs{ChangedIDs: ids, RefreshID: job.ID})
		}
		return w.enqueuePartialCorrelate(ctx, ids, changeRun{ID: runID})
	}
	if c.Type == connector.TypeKubernetes {
		if err := w.connectors.ReserveKubernetesInventory(ctx, c); err != nil {
			if recErr := recordSync(ctx, w.connectors, c.ID, err, false, false); recErr != nil {
				logger.Error().Err(recErr).Msg("record sync failed")
			}
			return fmt.Errorf("Work: Kubernetes inventory: %w", err)
		}
		ctx = collect.WithKubernetesIdentityGate(ctx, func(ctx context.Context, scope, uid string) error {
			return w.connectors.VerifyKubernetesInventory(ctx, c, scope, uid)
		})
	}

	// recorded keeps the changes and IDs of this sweep's findings once their
	// payloads are released (sync_findings.go).
	var recorded recordedFindings
	cfg, readsKnown := syncConfig(ctx, w.connectors, c)
	if len(job.Args.ChangedScopes) > 0 {
		cfg = maps.Clone(cfg)
		cfg[collect.PriorityScopesConfigKey] = strings.Join(job.Args.ChangedScopes, ",")
	}
	split, err := w.splitStep(ctx, job, c.ID, collector, cfg)
	if err != nil {
		return err // a snooze while the run's scope jobs read
	}
	if split != nil {
		start = split.run.StartedAt // the sweep's reads began when the run did
	}
	var phases syncPhases
	defer phases.log(&logger, c.ID, start)
	var res collect.Result
	var streamed streamedFindings
	var partialNote string
	var runErr error
	if split != nil {
		res, partialNote, runErr = split.collect(ctx, &phases, cfg)
	} else {
		res, streamed, partialNote, runErr = collectWithinBudget(ctx, collectionDeadline(ctx, start), &phases, collector, cfg, &recorded, w.findings, w.suppressions, c.ID)
	}
	if deferral := syncDeferral(ctx, runErr); deferral != nil {
		return deferredSync(ctx, c.ID, deferral)
	}
	collectionPartial := res.Partial
	// What was read is written in a window of its own (sync_window.go).
	ctx, window := openWriteWindow(ctx, time.Now())
	defer window.close()
	// Tell admission the peak held by a successful collection.
	var providerScopes []collect.ScopeEnumeration
	if runErr == nil {
		worklimit.ObserveHeld(ctx, syncHeldBytes(res, streamed))
		providerScopes = deliveredProviderScopes(ctx, w.metrics, c.ID, &res)
	}
	// A sync a probe asked for measures from the change only once it has read
	// every changed scope; one that did not cannot say the change reached its
	// findings, and measures from its own start like any other sync. Its
	// offered findings carry the origin and the run.
	measured := runErr == nil && job.Args.ChangedAt > 0 && readChangedScopes(job.Args.ChangedScopes, res.ReadScopes, res.UnreadScopes)
	if !measured && job.Args.ChangedAt > 0 {
		logger.Info().Str("connector_id", c.ID).Strs("changed_scopes", job.Args.ChangedScopes).
			Msg("change latency not measured: the sync did not read every changed scope in full")
	}
	run := changeRun{ID: runID, ConnectorID: c.ID}
	run.Origin, run.OriginMs = syncChangeOrigin(job, measured, start)
	recordChangeRun(ctx, w.runs, run)
	ctx = withChangeOrigin(ctx, run)
	// Persist any capability this sweep proved (e.g. AWS Identity Center's
	// sso_admin — internal/collect/aws/identitycenter.go) regardless of runErr:
	// a collector can prove a capability in one region/scope and still fail
	// overall in another, and the proof must survive that failure the same
	// way CompletedEnumerations does. See sync_capabilities.go.
	if len(res.ProvenCapabilities) > 0 {
		recordProvenCapabilities(ctx, w.connectors, c.ID, res.ProvenCapabilities, time.Now())
	}
	if runErr == nil {
		w.inventory.apply(ctx, c, &res)
		// One row per image before anything hashes or writes them: a registry
		// listing's row and a workload's row for the same digest would otherwise
		// race, and the last one written erases the other's facts.
		res.Assets = collect.MergeImageAssets(res.Assets)
	}
	var findingCount, changedAssets int
	var skipped bool
	// stamped: this sweep's inventory write reached ClickHouse, so every
	// collected asset carries a last_seen from this sweep. False when the write
	// failed or was left out (asset.RestampWriteInterval); evaluateForget reads
	// last_seen as absence and must not run then.
	var stamped bool
	// changedAssetIDs tracks which assets were new/changed so CSPM checks only
	// run against them — unchanged assets' findings already exist in CH with
	// their enriched scores and must not be overwritten with Score=0.
	var changedAssetIDs map[string]bool
	// toIngest and currentHashes are hoisted here so the post-ingest hash-update
	// block can reference them without re-declaring inside the inner else scope.
	var toIngest []asset.Asset
	var currentHashes map[string]connector.StoredAssetHash
	// landed: the assets new to this sweep that its inventory write stored
	// (recordLandedAssets).
	var landed []asset.Asset
	// Observe-only deletion signal: how many stored asset hashes this sweep did
	// not see, whether or not reconciliation was allowed to act on them.
	// candidatesKnown stays false when the stored set was never loaded, so an
	// unmeasured sweep does not publish a zero (see recordDeletionSignal).
	var deletionCandidates int
	var candidatesKnown bool
	var deletionWork bool
	// needBackfill: the deployed check registry differs from the one recorded on
	// this connector's stored fingerprint, so new/changed checks must run against
	// ALL collected assets (not just changed ones) to backfill immediately.
	// Persisted per connector inside sync_fingerprint, never in memory on the
	// shared SyncWorker: a per-process value would backfill only the FIRST
	// connector synced per worker process; every other connector's unchanged
	// assets would never be re-checked, so newly deployed checks with real
	// violations would produce zero findings on every connector but the first.
	checksFP := w.backfillChecksFingerprint()
	needBackfill := false
	// stored is what the last successful sweep recorded; day is the UTC day
	// the time-dependent checks last ran on every asset, advanced below only
	// when this sweep actually re-ran them (recheckTimeDependent).
	stored := splitSyncFingerprint(c.SyncFingerprint)
	today := clockDay(start)
	day := stored.day
	// CIEM runs before the fingerprint so its privilege-tier stamps are part
	// of what is hashed, ingested and checked (see analyzeIAM).
	var ciemInput []asset.Asset
	var ciemResult ciem.AnalysisResult
	// ciemUnread is why CIEM could not read its organization evidence, for
	// the connector's note.
	var ciemUnread string
	// partial widens res.Partial with a CIEM input that could not be read
	// (an account's SCP set): the privesc findings it withheld must not be
	// resolved for their absence, and the sweep is not a clean no-op.
	partial := res.Partial
	// budgetCut is only a collection that hit its deadline, not any best-effort skip:
	// a role missing one permission is partial on every sweep and must still finish
	// its backfill and daily re-check.
	budgetCut := partialNote != ""
	if runErr == nil {
		stampProvenance(res.Assets, c)
		if c.Type == connector.TypeAWS && w.assets != nil {
			alignGuardDutyPods(ctx, w.assets, w.findings, res.Assets, res.Findings)
		}
		if c.Type == connector.TypeAWS && w.connectors != nil {
			var stored orgAccountStore
			if w.assets != nil {
				stored = w.assets
			}
			stampTrustedAccountOwnership(ctx, w.connectors, stored, res.Assets, start)
		}
		var owners accountSyncReader
		if w.connectors != nil {
			owners = w.connectors
		}
		stopAnalyze := phases.time(&phases.analyze)
		ciemInput, ciemResult, ciemUnread, runErr = analyzeIAM(ctx, w.assets, owners, res.Assets)
		stopAnalyze()
		partial = partial || ciemUnread != ""
	}
	reads := scopeReadTimes{at: collect.DecodeScopeReads(cfg[collect.ScopeReadsConfigKey]), known: readsKnown}
	var gap coverageGap
	if runErr == nil {
		// A sweep whose only shortfall is regions excluded as unreachable read
		// everything it can, so it reconciles like a complete one (gapOnly).
		if gap = observeCoverageGap(ctx, w.connectors, c.ID, res, partialNote, ciemUnread, start); gap.only {
			res.Partial, partial = false, false
		}
	}
	// Before the fingerprint, like the CIEM stamps: a DNS target that goes away
	// changes its record's verdict, and so what the takeover checks see.
	if runErr == nil && w.assets != nil && w.connectors != nil {
		stampDNSTakeoverTargets(ctx, w.assets, w.connectors, c, res.Assets, partial, start)
	}
	if runErr == nil {
		needBackfill = stored.checksFP != checksFP

		// Phase 1: connector-level short-circuit. Compute a combined
		// fingerprint over all collected assets. If it matches what we stored
		// after the last successful ingest AND the check registry is unchanged,
		// skip redundant checks/enrichment, but still write fresh observations.
		// A pending check backfill must NOT short-circuit:
		// the skip path bypasses the check run, which is exactly how new checks
		// stayed dark on stable connectors.
		newFP := asset.ConnectorFingerprint(res.Assets)
		if newFP != "" && !needBackfill && newFP == stored.assetFP {
			skipped = true
			// Assets AND edges are re-stamped on a no-change sweep too, for the
			// same reason: both tables are ReplacingMergeTree with no delete
			// path, so a row that stops being re-inserted is indistinguishable
			// from one that still exists. Every graph_edges reader filters on
			// synced_at freshness (graphschema.EdgeFreshnessCond) and every
			// asset liveness gate filters on last_seen
			// (asset.EphemeralLivenessCond) — never stamping evicts a stable
			// connector's live rows from the graph.
			//
			// The write is deliberately NOT gated on the content diff. See
			// restampLastSeen for why "wrote nothing because nothing changed"
			// silently turns last_seen into "last CHANGED" and drops stable live
			// assets from the graph. The asset service leaves it out only while
			// the identical rows it wrote last are younger than
			// asset.RestampWriteInterval, and reports that as stamped == false.
			stopWrite := phases.time(&phases.write)
			stamped, runErr = w.assets.IngestStamped(connectorLoadSet(ctx, c.ID), restampLastSeen(res.Assets, time.Now()), res.Edges)
			stopWrite()
			msg := "connector sync: no changes — skipped enrich, re-stamped assets + edges"
			if runErr == nil && !stamped {
				msg = "connector sync: no changes — skipped enrich; assets + edges were written recently and keep those stamps"
			}
			logger.Info().Str("connector_id", c.ID).
				Int("assets", len(res.Assets)).Int("edges", len(res.Edges)).
				Msg(msg)
		} else {
			// Phase 2: per-asset diff — only write new/changed assets.
			// Load current hashes from Postgres (indexed read, O(connector size))
			// instead of from ClickHouse (full table scan, O(total assets)).
			var diffErr error
			stopDiff := phases.time(&phases.diff)
			currentHashes, diffErr = w.connectors.GetAssetHashes(ctx, c.ID)
			if diffErr != nil {
				// Diff query failed — fall back to full write (all assets changed).
				log.FromContext(ctx).Warn().Err(diffErr).
					Str("connector_id", c.ID).Msg("sync: asset diff failed, falling back to full write")
				toIngest = res.Assets
			} else {
				var changedExistingIDs []string // existed before AND changed — diffable
				toIngest, changedAssetIDs, changedExistingIDs = diffAssets(res.Assets, currentHashes)
				// Per-field change log: fetch the pre-write versions of changed
				// assets, diff against the new ones, and append to the audit log so
				// the drift timeline can show exactly what changed. Best-effort.
				w.writeAssetChangeLog(ctx, c.ID, res.Assets, changedExistingIDs)
			}
			stopDiff()
			changedAssets = len(toIngest)
			logger.Debug().Str("connector_id", c.ID).
				Int("total", len(res.Assets)).Int("changed", changedAssets).
				Msg("connector sync: per-asset diff")
			// Write EVERY collected asset, not just the changed ones, and always
			// refresh edges (topology changes even when asset content is stable).
			// The diff still decides what gets re-CHECKED and re-ENRICHED
			// (changedAssetIDs below) — that is the expensive half the diff exists
			// to skip. It must not also decide what gets re-OBSERVED: see
			// restampLastSeen.
			stopWrite := phases.time(&phases.write)
			stamped, runErr = w.assets.IngestStamped(connectorLoadSet(ctx, c.ID), restampLastSeen(res.Assets, time.Now()), res.Edges)
			stopWrite()
			if runErr == nil {
				landed = newAssets(toIngest, currentHashes)
			}
		}
	}

	// Retire the stored edges a complete edge set no longer holds (an ECS
	// service's images of earlier deployments).
	if runErr == nil && w.assets != nil {
		if n, err := retireSupersededEdges(ctx, w.assets, res, start); err != nil {
			logger.Warn().Err(err).Str("connector_id", c.ID).Msg("sync: superseded edges not retired; the next sweep retries")
		} else if n > 0 {
			logger.Info().Str("connector_id", c.ID).Int("edges", n).Msg("sync: retired edges a complete edge set no longer holds")
		}
	}
	// Persist the CIEM analysis (run above, before the fingerprint).
	// Scores were applied to the current observation before its fingerprint and
	// write. Never re-insert the pre-restamp analysis rows over inventory.
	// Paths: emit can_escalate_to edges into ClickHouse so the graph shows the
	// full CIEM attack chain, not only the CanAssume edges from trust policies.
	// Runs on skipped sweeps too: the can_escalate_to edges must keep being
	// re-stamped (freshness eviction, see above).
	if runErr == nil && w.assets != nil {
		writeEscalationEdges(ctx, w.assets, c.ID, ciemInput, ciemResult, escalationSetComplete(partial, gap), start)
	}

	// A streamed collection recorded its findings before any of the above was
	// known (sync_stream.go). The check phase offers everything recorded so far
	// and treats findings on changed assets as changed; what it will not do for
	// the streamed ones is done here.
	if streamed.used {
		findingCount = recorded.count
		if skipped || runErr != nil {
			recorded.offer(ctx, w.findings)
		} else if streamed.recorded > 0 {
			offerChangedAssetFindings(ctx, w.findings, changeQueueFromContext(ctx), changedAssetsToOffer(res.Assets, changedAssetIDs, currentHashes, streamed.allNew))
		}
	}

	// Run CSPM checks over what was collected and record the findings. A check
	// failure must not mask a successful collection, so it only sets runErr if
	// collection itself succeeded.
	if !skipped && runErr == nil {
		// CSPM checks run on changed/new assets by default. Unchanged
		// assets already have findings with enriched scores — re-recording with
		// Score=0 would overwrite them. The exception: if the check registry
		// changed (new checks deployed), run ALL assets so new checks backfill
		// immediately instead of waiting for assets to change naturally.
		// Provider-native findings (GuardDuty, GHAS, GCP SCC) are always included.
		checkTargets := res.Assets
		if changedAssetIDs != nil && !needBackfill {
			// Normal path: only run checks on changed assets.
			checkTargets = make([]asset.Asset, 0, len(changedAssetIDs))
			for _, a := range res.Assets {
				if changedAssetIDs[a.ID] {
					checkTargets = append(checkTargets, a)
				}
			}
		} else if needBackfill {
			log.FromContext(ctx).Info().
				Str("checks_fingerprint", checksFP).
				Str("connector_id", c.ID).
				Int("assets", len(res.Assets)).
				Msg("sync: check registry changed — running all assets for backfill")
		}
		// Publish how much of this connector's estate each check can actually
		// evaluate, over the FULL collected set rather than the changed-asset
		// subset — the question is what the check can see, not what moved.
		recordCheckEvaluability(w.metrics, c.ID, w.checks, res.Assets)
		now := time.Now()
		// CIEM privesc findings come from the unified engine, not the
		// check registry — scoped to the same changed-asset target set as CSPM.
		ciemTargets, retargeted := ciemRecordTargets(res.Assets, checkTargets, ciemResult)
		// Check, provider-native and CIEM findings are recorded one after the
		// other rather than as one concatenated slice, which would hold a second
		// copy of the collector's findings.
		diff := observationDiff(changedAssetIDs)
		recorded.moved, recorded.alerts = movedResources(res), w.alerts
		runErr = w.checks.RunBatched(checkTargets, now, findingRecordChunk, func(batch []finding.Finding) error {
			return recorded.record(ctx, w.findings, w.suppressions, batch, diff, "")
		})
		if runErr == nil {
			runErr = recorded.record(ctx, w.findings, w.suppressions, res.Findings, diff, c.ID)
		}
		if runErr == nil {
			runErr = recorded.record(ctx, w.findings, w.suppressions, ciemFindings(ciemResult.Findings, ciemTargets, now), diff, "")
		}
		res.Findings = nil
		findingCount = recorded.count
		// Enrich what this sync created or changed, and what sits on a changed
		// asset. Provider findings re-sent unchanged on unchanged assets are not
		// offered: they would only crowd the bounded pending table ahead of the
		// findings that did change. Offered even when a later chunk failed: the
		// chunks before it are stored, and the retry will read them as unchanged
		// and offer nothing for them.
		enqueueObservedChanges(ctx, w.findings, recorded.changes)
		if runErr == nil {
			// Lifecycle reconcile: the checks just ran against
			// checkTargets — any stored open check finding on those resources
			// that was NOT re-emitted is fixed. Best-effort: a reconcile error
			// must not fail a successful sync; the next sweep retries.
			reconcileResolvedFindings(ctx, w.findings, w.checks, checkTargets, recorded.emitted, partial)
			reconcileCIEMFindings(ctx, w.findings, w.checks, res.Assets, ciemTargets, retargeted, ciemResult, recorded.emitted, partial)
			if len(checkTargets) == len(res.Assets) {
				day = recheckedDay(stored.day, today, budgetCut) // the full registry, time-dependent checks included, just ran on every asset
			}
		}
	}

	// Time-dependent checks (an end-of-life date compared to today) re-run on
	// every applicable asset once per UTC day — on a skipped sweep too, which
	// is exactly the stable fleet whose finding would otherwise never fire.
	if runErr == nil && day != today {
		ran := make(map[string]bool, len(changedAssetIDs))
		if !skipped {
			for id := range changedAssetIDs {
				ran[id] = true
			}
		}
		n, err := recheckTimeDependent(ctx, w.findings, w.findings, w.checks.TimeDependent(), res.Assets, ran, partial, time.Now())
		if err != nil {
			runErr = fmt.Errorf("Work: %w", err)
		} else {
			day = recheckedDay(stored.day, today, budgetCut)
			findingCount += n
		}
	}

	// Provider-native findings are not derived from assets, so an unchanged
	// asset fingerprint says nothing about them: a new GuardDuty detection on a
	// stable account would otherwise never be recorded, and an un-archived one
	// would stay resolved. Record them on a no-change sweep too.
	if skipped && runErr == nil && len(res.Findings) > 0 {
		findingCount += len(res.Findings)
		runErr = recorded.record(ctx, w.findings, nil, res.Findings, observationDiff(map[string]bool{}), c.ID)
		res.Findings = nil
		enqueueObservedChanges(ctx, w.findings, recorded.changes)
	}

	// Only after this sweep's findings are recorded: a finding the listing
	// returned must be stored as open before anything reasons about what the
	// listing did not return. Best-effort, like the reconcile above.
	if runErr == nil {
		reconcileGuardDutyFindings(ctx, w.findings, c.ID, providerScopes, recorded.emitted)
		reconcileDefenderAlerts(ctx, w.findings, c.ID, providerScopes, recorded.emitted)
		reconcileProviderClosures(ctx, w.findings, c.ID, res.ClosedFindings, recorded.emitted)
		reconcileIaCFindings(ctx, w.findings, c.ID, res.CompletedEnumerations, recorded.emitted, res.UndecidedFindings)
	}

	// On a successful full ingest (not skipped), store the new fingerprint so the
	// next sweep can short-circuit if nothing changes again. Best-effort — a
	// fingerprint write failure must not fail a successful sync.
	// A skipped sweep writes it only to advance the re-check day.
	if runErr == nil && (!skipped || day != stored.day) {
		newFP := combineSyncFingerprint(syncFingerprint{assetFP: asset.ConnectorFingerprint(res.Assets), checksFP: backfilledChecksFP(stored.checksFP, checksFP, budgetCut), day: day})
		if err := w.connectors.UpdateSyncFingerprint(ctx, c.ID, newFP); err != nil {
			logger.Warn().Err(err).Str("connector_id", c.ID).
				Msg("sync: fingerprint update failed (next sweep will re-sync)")
		}
	}
	if runErr == nil {
		// Lifecycle reconciliation follows observations, including unchanged ones.
		// Content deduplication only skips checks and enrichment.
		if skipped {
			var err error
			currentHashes, err = w.connectors.GetAssetHashes(ctx, c.ID)
			if err != nil {
				currentHashes = nil
				logger.Warn().Err(err).Str("connector_id", c.ID).Msg("sync: lifecycle hash read failed; reconciliation will retry")
			}
		}
		// Update per-asset hashes in Postgres for changed assets, and for
		// unchanged ones whose stored account is stale (hashEntries). Best-effort.
		if entries := hashEntries(toIngest, res.Assets, currentHashes); len(entries) > 0 {
			if err := w.connectors.UpsertAssetHashEntries(ctx, c.ID, entries); err != nil {
				logger.Warn().Err(err).Str("connector_id", c.ID).Msg("sync: hash upsert failed")
			} else {
				landed = nil
			}
		}

		// Remove hashes for assets no longer returned by the collector (deleted in
		// cloud) and resolve their findings, only for the (region, type) pairs a
		// scope this sweep read in full (collect.Result.CompletedEnumerations,
		// findDeletedAssets). On a partial collection (res.Partial) an absent
		// asset may just be un-fetched, so only forget.Family.PartialSweepSafe
		// scopes retire (reconcilableScopes): an AWS region's own listing.
		// OCI is the exception in both directions: absence is never evidence
		// there, and a resource the provider explicitly reports as terminated
		// is retired even when a sibling scope made the sweep partial.
		if c.Type == connector.TypeKubernetes && !res.Partial && currentHashes != nil {
			if err := w.addQuarantinedPods(ctx, c, res, currentHashes); err != nil {
				logger.Warn().Err(err).Str("connector_id", c.ID).Msg("sync: quarantined pod recovery deferred until the next complete enumeration")
				deletionWork = true
			}
		}
		repairHashAccounts(ctx, w.assets, w.connectors, c.ID, res, currentHashes)
		out := reconcileDeletions(ctx, w.connectors, w.findings, c.ID, c.Type, res, currentHashes, start, deletionWork)
		deletionCandidates, candidatesKnown, deletionWork = out.candidates, out.known, out.work

		if len(changedAssetIDs) > 0 {
			ids := make([]string, 0, len(changedAssetIDs))
			for id := range changedAssetIDs {
				ids = append(ids, id)
			}
			markRunSynced(ctx, w.runs, runID)
			if err := w.enqueuePartialCorrelate(ctx, ids, run); err != nil {
				// The sync's writes landed; only the prompt partial correlate is
				// lost. The next full correlate sweep covers these assets.
				logger.Error().Err(err).Str("connector_id", c.ID).Int("changed_ids", len(ids)).
					Msg("sync: partial correlate not recorded; the next full sweep covers it")
			}
			enqueueAdvisoryMatch(ctx, res.Assets, changedAssetIDs, currentHashes)
		}
	}

	runErr = syncOutcome(ctx, runErr)
	if runErr != nil {
		recordLandedAssets(ctx, w.connectors, c.ID, landed)
	}
	// Observe-only (nothing is deleted or resolved off the back of this): publish
	// which collector scopes proved a complete enumeration this sweep, and how
	// much stored inventory the sweep would have judged deleted. Only on a
	// successful collection — a failed Collect's asset set is not a statement
	// about what exists.
	if runErr == nil {
		recordDeletionSignal(w.metrics, c.ID, res, deletionCandidates, candidatesKnown, time.Now())
		evaluateForget(ctx, w.forget, w.metrics, c.ID, res, start, stamped)
	}

	runErr = window.name(ctx, syncOutcome(ctx, runErr))
	if deferral := syncDeferral(ctx, runErr); deferral != nil {
		return deferredSync(ctx, c.ID, deferral)
	}
	if runErr == nil && c.Type == connector.TypeAWS && c.Config[connector.ConfigKeyDiscoverEKS] == "true" {
		clusters, regions, complete := eksReconciliationInput(c, res, collectionPartial)
		if complete {
			covered, err := w.connectors.EKSRetirementCovered(ctx, c.ID, regions)
			if err != nil {
				logger.Warn().Err(err).Msg("EKS retirement coverage could not be checked")
			}
			complete = err == nil && covered
		}
		out, err := w.connectors.ReconcileDiscoveredEKS(ctx, c.ID, clusters, complete)
		if err != nil {
			logger.Warn().Err(err).Msg("EKS discovery reconciliation failed; the next sync retries")
		}
		if len(out.CreatedIDs) > 0 {
			if client, cerr := river.ClientFromContextSafely[pgx.Tx](ctx); cerr != nil {
				logger.Warn().Err(cerr).Msg("EKS child sync not enqueued; the next sweep picks it up")
			} else {
				for _, id := range out.CreatedIDs {
					if _, err := client.Insert(ctx, SyncConnectorArgs{ConnectorID: id, Trigger: syncTriggerPeriodic}, nil); err != nil {
						logger.Warn().Err(err).Str("connector_id", id).Msg("EKS child sync not enqueued; the next sweep picks it up")
					}
				}
			}
		}
	}
	// Only a sync whose writes all landed moves its scopes' read times: one
	// that failed reads the same scopes first again (sweepOrder).
	if runErr == nil {
		recordScopeReads(ctx, w.connectors, c.ID, res.ReadScopes, start)
	}
	rec := sweepRecordFor(res, gap, partial, partialNote, ciemUnread, reads, c.CreatedAt, time.Now())
	if recErr := recordSyncNoted(ctx, w.connectors, c.ID, runErr, rec.note,
		cleanNoOp(runErr, skipped, rec.notClean, needBackfill) && !deletionWork, rec.partial, rec.cause); recErr != nil {
		logger.Error().Err(recErr).Msg("record sync failed")
		if job.Args.ConnectorReceipt {
			return errors.Join(runErr, recErr)
		}
	}
	if runErr == nil {
		recordCoverageGaps(ctx, w.connectors, c.ID, cfg, rec.gap)
		recordNotOffered(ctx, w.connectors, c, res)
	}
	split.close(ctx, runErr)
	if runErr != nil {
		if snooze := interruptedSnooze(ctx, runErr); snooze != nil {
			return snooze
		}
		// A permanent failure (e.g. the hub can't assume this account's role)
		// will fail identically on every retry, so cancel instead of burning
		// attempts and worker slots.
		if errors.Is(runErr, collect.ErrPermanent) {
			return river.JobCancel(fmt.Errorf("Work: sync connector %s (permanent): %w", c.ID, runErr))
		}
		return fmt.Errorf("Work: sync connector %s: %w", c.ID, runErr)
	}
	logger.Info().Str("connector_id", c.ID).
		Int("assets", len(res.Assets)).Int("changed", changedAssets).Int("findings", findingCount).
		Bool("skipped", skipped).
		Dur("elapsed", time.Since(start)).
		Msg("connector synced")
	observeChangeLatency(ctx, w.metrics, obs.ChangeStageRecorded, []changeRun{run}, time.Now())
	if job.Args.ConnectorReceipt {
		if partial {
			return river.RecordOutput(ctx, "partial_inventory")
		}
		return queueRefreshStage(ctx, CorrelateArgs{RefreshID: job.ID})
	}
	return nil
}

// stampProvenance records which connector produced each asset, in reserved
// prov_ metadata keys, so the reasoner can weigh an asset's origin.
// Done here at the single sync chokepoint — no collector needs to know its own
// connector, and the prov_ prefix keeps it clear of collector-set metadata.
//
// It also stamps the environment the operator declared on the connector for
// the asset's account (connector.DeclaredEnvironment), which
// asset.ClassifyEnvironment reads below the resource's own tags. Collectors
// build a fresh metadata map every sweep, so a cleared declaration leaves no
// stale stamp, and a changed one changes the content hash, so the next sync
// re-enriches the connector's findings with it.
func stampProvenance(assets []asset.Asset, c connector.Connector) {
	for i := range assets {
		if assets[i].Metadata == nil {
			assets[i].Metadata = map[string]string{}
		}
		assets[i].Metadata["prov_connector_id"] = c.ID
		assets[i].Metadata["prov_connector_type"] = string(c.Type)
		delete(assets[i].Metadata, asset.MetaDeclaredEnvironment)
		delete(assets[i].Metadata, asset.MetaDeclaredEnvironmentSource)
		if env, source, ok := c.DeclaredEnvironment(assets[i].AccountID); ok {
			assets[i].Metadata[asset.MetaDeclaredEnvironment] = string(env)
			assets[i].Metadata[asset.MetaDeclaredEnvironmentSource] = source
		}
	}
}

// eksReconciliationInput retains the collector's original partial flag: a
// later coverage-gap classification must not turn unread regions into absence.
func eksReconciliationInput(c connector.Connector, res collect.Result, partial bool) ([]connector.DiscoveredEKSCluster, map[string]string, bool) {
	var clusters []connector.DiscoveredEKSCluster
	delivered := make(map[deliveredKey]int)
	for _, a := range res.Assets {
		if a.Type == "eks_cluster" {
			clusters = append(clusters, connector.DiscoveredEKSCluster{ARN: a.ID, Name: a.Name, Region: a.Region})
			delivered[deliveredKey{account: a.AccountID, region: a.Region, typ: a.Type}]++
		}
	}
	regions := make(map[string]string)
	for _, proof := range res.CompletedEnumerations {
		if region, ok := strings.CutSuffix(proof.Scope, "/eks:clusters"); ok && proof.Account != "" && proof.Count >= 0 && delivered[deliveredKey{account: proof.Account, region: region, typ: "eks_cluster"}] >= proof.Count {
			regions[region] = proof.Account
		}
	}
	complete := !partial && len(res.ReadScopes) > 0 && len(res.UnreadScopes) == 0 && len(res.UnreachableScopes) == 0 && c.Config["excluded_regions"] == "" && len(regions) > 0
	for _, scope := range res.ReadScopes {
		if scope != "global services" && regions[scope] == "" {
			complete = false
		}
	}
	return clusters, regions, complete
}
