package jobs

import (
	"context"
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/forget"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// deletionStore is what deletion reconciliation reads and writes.
type deletionStore interface {
	deletionObserver
	deletionApplier
}

// deletionOutcome is what a sweep's deletion reconciliation reports back:
// the observe-only candidate count (known only when the stored set was
// loaded) and whether deletions are still pending for a later sweep.
type deletionOutcome struct {
	candidates int
	known      bool
	work       bool
}

// reconcileDeletions retires the stored assets this sweep proved gone, and
// resolves their findings. On a partial collection (res.Partial) only scopes
// read in full whose family is forget.Family.PartialSweepSafe (an AWS
// region's own listing, whatever a sibling region or service did) or
// forget.Family.PerRepository (one repository read in full) retire: any other
// absent asset may simply not have been read. OCI is the one other exception,
// see ociTerminalDecision. work carries in a pending deletion the caller
// already knows about.
func reconcileDeletions(ctx context.Context, conns deletionStore, findings findingLifecycler, connectorID string, connectorType connector.Type, res collect.Result, currentHashes map[string]connector.StoredAssetHash, start time.Time, work bool) deletionOutcome {
	logger := log.FromContext(ctx)
	out := deletionOutcome{work: work}
	covered := coveredScopes(reconcilableScopes(ctx, connectorID, res))
	decision := findDeletedAssets(currentHashes, res.Assets, covered)
	absentCount := decision.Considered
	canReconcile := !res.Partial || covered != nil
	if connectorType == connector.TypeOCI {
		decision = ociTerminalDecision(currentHashes, res)
		// An explicit terminal state remains evidence when a sibling scope fails.
		canReconcile = !res.Partial || len(decision.Candidates) > 0
	}
	// A superseded id is proof too, so it retires on a partial sweep as well.
	if ids := supersededIDs(currentHashes, res); len(ids) > 0 {
		decision = withProvenDeletions(decision, ids)
		canReconcile = true
	}
	out.work = out.work || len(decision.Candidates) > 0
	deletedIDs, confirmationErr := confirmedDeletionBatch(ctx, conns, connectorID, decision, canReconcile && currentHashes != nil, start)
	if confirmationErr != nil {
		out.work = true
		logger.Warn().Err(confirmationErr).Msg("sync: deletion confirmation failed; no hashes pruned")
	}
	// candidatesKnown/deletionCandidates feed recordDeletionSignal, which
	// publishes graph_sync_deletion_candidates{completeness=...}. The value
	// differs by branch on purpose — see recordDeletionSignal's doc comment
	// for the full reasoning:
	//   - res.Partial: EVERY absent hash (decision.Considered) is refused
	//     by the outer partial gate regardless of type/scope, so the raw
	//     count IS the honest "refused" volume.
	//   - !res.Partial: only deletedIDs passed confirmation and were attempted;
	//     decision.Considered also counts rows this sweep intentionally
	//     left alone (untyped, uncovered, or over-cap-refused), so
	//     publishing it into the "complete"/acted bucket would overstate
	//     what happened. len(deletedIDs) is the attempted volume.
	out.candidates, out.known = absentCount, currentHashes != nil
	if canReconcile {
		out.candidates = len(deletedIDs)
		if res.Partial {
			// Partial-sweep telemetry counts refused absences: what neither a
			// scope read in full (an AWS region's listing, one repository) nor
			// an OCI terminal proof accounted for.
			out.candidates = absentCount - len(deletedIDs)
			logger.Info().Int("retired", len(deletedIDs)).Msg("sync: partial collection — retired only what scopes read in full (an AWS region's listing, one repository) or OCI terminal proofs showed gone")
		}
		for offset := 0; offset < len(deletedIDs); offset += deletionCap {
			applyDeletions(ctx, conns, findings, connectorID, deletedIDs[offset:min(offset+deletionCap, len(deletedIDs))], start)
		}
		// A connector whose collector declares no scope that forget's audited
		// allow-list accepts (see coveredScopes)
		// completes every sweep clean and yet reconciles nothing at all for
		// the affected types: covered==nil (or missing the right (region,
		// type) key) makes every candidate of that type "unscoped" forever.
		// That is the deliberate, safe interim state, but it must be VISIBLE
		// rather than silently inert — an operator watching only
		// deletion_candidates{completeness="complete"} drop to 0 for a whole
		// connector would otherwise have no explanation for it. untyped vs
		// uncovered are logged separately because they point at different
		// fixes: untyped means the collector stored the asset without a type,
		// uncovered means no scope has proven this (region, type) complete
		// THIS sweep (structural, until MarkComplete coverage grows).
		if decision.Considered > 0 && len(deletedIDs) < decision.Considered {
			logger.Info().Str("connector_id", connectorID).
				Int("candidates", decision.Considered).
				Int("untyped", decision.UnscopedNoType).
				Int("uncovered", decision.UnscopedUncovered).
				Int("accepted", len(deletedIDs)).
				Msg("sync: some deletion candidates suppressed — untyped means the collector stored no asset_type for that row, uncovered means no completed scope proved that (region, type) enumerated this sweep")
		}
		if decision.Refused > 0 {
			logger.Info().Str("connector_id", connectorID).
				Int("candidates", decision.Refused).Int("confirmed_batch", len(deletedIDs)).
				Int("pending", decision.Refused-len(deletedIDs)).
				Msg("sync: large deletion set requires repeated complete absence; draining confirmed batches")
		}
	} else {
		logger.Info().Str("connector_id", connectorID).
			Int("deletion_candidates", decision.Considered).
			Int("completed_scopes", len(res.CompletedEnumerations)).
			Msg("sync: partial collection — skipping deletion reconciliation (absent≠deleted)")
	}
	return out
}

// supersededIDs are the stored ids this sweep proved superseded
// (collect.Result.Superseded): held under the same type, and not collected
// again this sweep under the same id.
func supersededIDs(stored map[string]connector.StoredAssetHash, res collect.Result) []string {
	if len(res.Superseded) == 0 || len(stored) == 0 {
		return nil
	}
	collected := make(map[string]bool, len(res.Assets))
	for _, a := range res.Assets {
		collected[a.ID] = true
	}
	var out []string
	for _, s := range res.Superseded {
		if h, ok := stored[s.ID]; ok && s.ID != "" && h.AssetType == s.AssetType && !collected[s.ID] && !slices.Contains(out, s.ID) {
			out = append(out, s.ID)
		}
	}
	return out
}

// withProvenDeletions adds proven ids to a deletion decision. The deletion
// cap still applies: past it the whole set waits for durable confirmation,
// as any large decision does.
func withProvenDeletions(d deletionDecision, ids []string) deletionDecision {
	for _, id := range ids {
		if slices.Contains(d.Candidates, id) {
			continue
		}
		d.Candidates = append(d.Candidates, id)
		d.UnscopedUncovered = max(d.UnscopedUncovered-1, 0)
		if d.Refused == 0 {
			d.Deleted = append(d.Deleted, id)
		}
	}
	if d.Refused > 0 || len(d.Deleted) > deletionCap {
		d.Refused, d.Deleted = len(d.Candidates), nil
	}
	return d
}

// reconcilableScopes is the completed scopes this sweep may retire against.
// A scope whose declared count did not reach res.Assets (a collector that
// claimed and then lost its payload) is dropped, so its absences never read
// as deletions. On a partial sweep only forget.Family.PartialSweepSafe and
// forget.Family.PerRepository scopes remain: their claim stands on its own
// error handling or on one repository's own full read, while another
// family's claim may lean on the whole sweep having been read.
func reconcilableScopes(ctx context.Context, connectorID string, res collect.Result) []collect.ScopeEnumeration {
	if len(res.CompletedEnumerations) == 0 {
		return nil
	}
	delivered := deliveredCounts(res.Assets)
	var out []collect.ScopeEnumeration
	for _, se := range res.CompletedEnumerations {
		sc, ok := forget.ParseScope(se.Scope)
		if !ok {
			continue
		}
		if res.Partial && !sc.Family.PartialSweepSafe && !sc.Family.PerRepository {
			continue
		}
		if !scopeDelivered(sc, se, delivered) {
			log.FromContext(ctx).Warn().Str("connector_id", connectorID).Str("scope", se.Scope).Int("declared", se.Count).
				Msg("sync: scope declared complete but its assets did not all reach the result; it retires nothing this sweep")
			continue
		}
		out = append(out, se)
	}
	return out
}

// scopeDelivered reports whether a claimed scope's rows reached res.Assets at
// least its declared count. Count is the claim's rows across all its types
// (a repository's workflows claim three), so the types are summed; the AWS
// catalogue claims each type of a family separately, so there a short type
// cannot hide behind a sibling's surplus.
func scopeDelivered(sc forget.Scope, se collect.ScopeEnumeration, delivered map[deliveredKey]int) bool {
	n := 0
	for _, t := range se.Types {
		n += delivered[deliveredKey{region: sc.Region, typ: t}]
	}
	return n >= se.Count
}
