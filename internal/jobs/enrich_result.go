package jobs

import (
	"context"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/pkg/log"
)

type preparedEnrichmentWork struct {
	finding   finding.Finding
	cached    enrichcache.Entry
	cacheHit  bool
	fp, ctxFP string
	graph     enrichcache.GraphContext
	// in is the fingerprint input fp and ctxFP hash, kept so the stored
	// fingerprints can follow the reason this enrichment wrote (storedFingerprints).
	in enrichcache.FingerprintInput
}

// Only production peer-aware scorers supply peer input. Keep custom scorers
// on their original fingerprint when they have no such scoring source.
func (w *EnrichWorker) preparePeers(ctx context.Context, rows []finding.Finding) (enricher, map[string]string) {
	if scorer, ok := w.enrich.(interface {
		PreparePeerScoring(context.Context, []finding.Finding) (enrich.BatchScorer, map[string]string)
	}); ok {
		return scorer.PreparePeerScoring(ctx, rows)
	}
	return w.enrich, nil
}

func (w *EnrichWorker) prepareEnrichment(ctx context.Context, f finding.Finding, cached enrichcache.Entry, cacheHit bool, peerInput string) (preparedEnrichmentWork, bool) {
	in, graphCtx := w.fingerprintFor(ctx, f, cached.Graph)
	in.PeerInputs = peerInput
	fp := enrichcache.Fingerprint(in)
	ctxFP := enrichcache.ContextFingerprint(in)

	// Change-gate: skip the whole enrich — and so the downstream decide,
	// which is enqueued only at the end of this method — when the finding's inputs
	// are unchanged and it was enriched within the freshness backstop. This is the
	// dominant ClickHouse saving: enrichment walks the blast radius per finding.
	//
	// Exception: ALWAYS enrich if the finding has score=0. Score=0 is the sentinel
	// for "never enriched" — a ClickHouse ReplacingMergeTree re-ingest can produce
	// a fresh score=0 row even though the cache says "fingerprint unchanged, done
	// recently". Without this guard, a large share of findings silently stay at
	// score=0 (invisible in triage) because the change-gate skips them.
	if w.enrichmentFresh(f.Score, cached, cacheHit, fp) {
		log.FromContext(ctx).Debug().Str("finding_id", f.ID).
			Msg("enrich skipped — unchanged and fresh")
		w.recordLegacyKey(ctx, f, cached)
		return preparedEnrichmentWork{}, true
	}

	return preparedEnrichmentWork{finding: f, cached: cached, cacheHit: cacheHit, fp: fp, ctxFP: ctxFP, graph: graphCtx, in: in}, false
}

// keyRecorder stores the scope key of a cache row written before keys were.
// enrichcache.Service implements it.
type keyRecorder interface {
	RecordKey(ctx context.Context, findingID string, k enrichcache.Key, inputFP string) error
}

// recordLegacyKey stores f's key on a fresh cache row that has none (written
// before enrich_cache held keys, ADR 116). A scoped bump counts such a row
// stale, since an unknown key is in every scope, while this gate, which
// hashes the real key, finds it current: without the key the pass would walk
// it, skip it here, and never converge. Best-effort: a failed write leaves
// the row for the next visit.
func (w *EnrichWorker) recordLegacyKey(ctx context.Context, f finding.Finding, cached enrichcache.Entry) {
	if !cached.Key.Unknown() {
		return
	}
	r, ok := w.cache.(keyRecorder)
	if !ok {
		return
	}
	if err := r.RecordKey(ctx, f.ID, keyOf(f), cached.InputFP); err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("finding_id", f.ID).Msg("enrich: recording a cached row's key failed")
	}
}

func (w *EnrichWorker) enrichmentFresh(score uint8, cached enrichcache.Entry, hit bool, fp string) bool {
	return score > 0 && hit && cached.InputFP == fp && w.clock().Sub(cached.EnrichedAt) < w.backstopFor(cached.FindingID)
}

// logicOnlyStale reports a finding whose stored verdict misses the change-gate
// only because enrichcache.LogicVersion moved: its inputs (context
// fingerprint) are unchanged and it is within the freshness backstop. Such a
// finding is still on the old logic (enrichcache.StaleLogic counts it), but
// nothing about it drifted, so re-scoring it belongs to the budgeted
// re-enrichment pass (ReenrichWorker), not to the drift sweep. An entry
// explicitly invalidated (InputFP "") or still marked by an unfinished batch is
// never logic-only.
func (w *EnrichWorker) logicOnlyStale(score uint8, cached enrichcache.Entry, hit bool, fp, ctxFP string) bool {
	return score > 0 && hit && cached.InputFP != "" && !enrichcache.IsPendingBatch(cached.InputFP) &&
		cached.InputFP != fp && cached.ContextFP == ctxFP && w.clock().Sub(cached.EnrichedAt) < w.backstopFor(cached.FindingID)
}

// storedFingerprints are the fingerprints to record for an enrichment. fp and
// ctxFP hashed the must-fix reason stored before this visit, which decides the
// repository SBOM coverage term; the next visit hashes the reason this one
// wrote. Recording the pre-visit term would make every finding whose reason
// moved into or out of that set (every new language package classed contained)
// miss the gate once more and be enriched and decided twice.
func (w *EnrichWorker) storedFingerprints(ctx context.Context, p preparedEnrichmentWork, score enrich.Score) (string, string) {
	after := p.finding
	after.MustFixReason = score.MustFixReason
	in := p.in
	in.RepoSBOMCoverage = w.repoSBOMCoverageFor(ctx, after)
	if in == p.in {
		return p.fp, p.ctxFP
	}
	return enrichcache.Fingerprint(in), enrichcache.ContextFingerprint(in)
}

// The caller has already checked alertable findings for concurrent resolution.
// Batch callers retain unfinished cache markers until every tail has completed.
func (w *EnrichWorker) finishEnrichment(ctx context.Context, p preparedEnrichmentWork, score enrich.Score, recordCache bool) error {
	f, cached, cacheHit, fp, ctxFP, graphCtx := p.finding, p.cached, p.cacheHit, p.fp, p.ctxFP, p.graph
	// A cache miss whose CONTEXT fingerprint matches the stored one is
	// attributable entirely to a LogicVersion bump, not to any real change in the
	// finding — the corpus-wide re-enrich a bump forces exists to let the new
	// scoring logic take effect, not to re-litigate every already-correct
	// decision. If the recomputed ScoreBand also matches what was stored, nothing
	// about this finding's disposition actually moved, so the decide/alert step
	// below is skipped. A genuine input change (context fingerprint differs) or a
	// brand-new finding (no cache entry) always falls through and decides/alerts
	// as before.
	//
	// Three deliberate edges:
	//   - The freshness backstop still wins: an entry older than the backstop was
	//     due a re-decide regardless of the bump, so a stale entry decides.
	//   - Band-granularity is the contract: a bump that moves the score WITHIN a
	//     band does not re-decide. Bands are what the decide pipeline consumes;
	//     within-band movement changes no disposition.
	contextUnchanged := cached.ContextFP == ctxFP
	//   - An explicitly invalidated entry (InputFP "", see
	//     invalidateExposedFindings) is never version-only: it was invalidated
	//     because graph context the fingerprint cannot see moved.
	versionOnlyNoOp := cacheHit && cached.InputFP != "" && !enrichcache.IsPendingBatch(cached.InputFP) && cached.InputFP != fp && contextUnchanged &&
		cached.ScoreBand == string(score.Band) &&
		w.clock().Sub(cached.EnrichedAt) < w.backstopFor(f.ID)
	inputsChanged := !cacheHit || cached.InputFP != fp

	// Record the fingerprint so the next sweep over this unchanged finding is a
	// no-op. Best-effort — a cache write failure must not fail the enrichment.
	if recordCache && w.cache != nil {
		storedFP, storedCtxFP := w.storedFingerprints(ctx, p, score)
		entry := enrichcache.Entry{
			FindingID:  f.ID,
			InputFP:    storedFP,
			ContextFP:  storedCtxFP,
			ScoreBand:  string(score.Band),
			EnrichedAt: w.cacheStamp(f.ID, score),
			Graph:      graphCtx,
			Key:        keyOf(f),
		}
		if err := w.cache.Put(ctx, entry); err != nil {
			log.FromContext(ctx).Error().Err(err).Str("finding_id", f.ID).
				Msg("enrich cache put failed")
		}
	}

	if versionOnlyNoOp {
		log.FromContext(ctx).Debug().Str("finding_id", f.ID).Str("band", string(score.Band)).
			Msg("enrich: version-bump-only re-score, band unchanged — decide/alert skipped")
		return nil
	}
	if inputsChanged {
		w.refreshFleetPackage(ctx, f)
	}

	// A suppressed finding is acknowledged-and-silenced: it must neither
	// re-alert nor enter the decision pipeline — checked BEFORE the alert
	// dispatch below, or an acknowledged critical re-pages on every cache-miss
	// re-enrich and on the freshness backstop. Fail soft on a suppression-store
	// hiccup (log + proceed) so a transient PG error doesn't silently drop
	// legitimate alerts/decisions.
	suppressed := false
	if w.suppress != nil && (score.Value >= enrich.ThresholdPipeline || (w.notify != nil && alertable(score))) {
		var supErr error
		suppressed, supErr = w.suppress.IsSuppressed(ctx, f.ID)
		if supErr != nil {
			log.FromContext(ctx).Error().Err(supErr).Str("finding_id", f.ID).
				Msg("suppression check failed; proceeding")
			suppressed = false
		}
	}

	// Alert only on an urgency TRANSITION (alertTransition): entering the page
	// band or must_fix, or rising a band. Re-enriching the same state — a
	// correlate invalidation, the freshness backstop, a flapping graph read —
	// sends nothing. Best-effort — alerting never fails the enrichment.
	if !suppressed && w.notify != nil {
		w.maybeAlert(ctx, f, score)
	}

	if score.Value < enrich.ThresholdPipeline {
		return nil // monitored, not reasoned
	}

	if suppressed {
		log.FromContext(ctx).Info().Str("finding_id", f.ID).
			Msg("finding suppressed; alert and decision skipped")
		return nil
	}

	// Carry the enriched score into the decision so it is recorded with it.
	f.Score = score.Value
	f.ScoreBand = string(score.Band)
	enqueueDecide(ctx, f)
	return nil
}
