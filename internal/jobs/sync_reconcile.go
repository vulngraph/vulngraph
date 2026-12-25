package jobs

import (
	"context"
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
// resolves their findings. A partial collection (res.Partial) retires nothing:
// an absent asset may simply not have been read. OCI is the one exception, see
// ociTerminalDecision. work carries in a pending deletion the caller already
// knows about.
func reconcileDeletions(ctx context.Context, conns deletionStore, findings findingLifecycler, connectorID string, connectorType connector.Type, res collect.Result, currentHashes map[string]connector.StoredAssetHash, start time.Time, work bool) deletionOutcome {
	logger := log.FromContext(ctx)
	out := deletionOutcome{work: work}
	covered := coveredScopes(res.CompletedEnumerations)
	decision := findDeletedAssets(currentHashes, res.Assets, covered)
	absentCount := decision.Considered
	canReconcile := !res.Partial
	if connectorType == connector.TypeOCI {
		decision = ociTerminalDecision(currentHashes, res)
		// An explicit terminal state remains evidence when a sibling scope fails.
		canReconcile = !res.Partial || len(decision.Candidates) > 0
	} else if res.Partial {
		// A per-repository scope rests on that repository's own full read, so a
		// sibling left unread does not weaken it: a partial sweep still retires
		// what those scopes prove gone, and nothing else.
		decision = findDeletedAssets(currentHashes, res.Assets, coveredScopes(perRepositoryScopes(res.CompletedEnumerations)))
		canReconcile = len(decision.Candidates) > 0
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
			// Partial-sweep telemetry counts refused absences. OCI terminal proofs
			// and per-repository scopes are proven apart from those absences.
			out.candidates = absentCount - len(deletedIDs)
			logger.Info().Int("proven_gone", len(deletedIDs)).Msg("sync: partial collection retired only what an OCI terminal state or a fully read repository proved gone")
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

// perRepositoryScopes keeps the claims of per-repository families
// (forget.Family.PerRepository): each rests on one repository's own full read.
func perRepositoryScopes(completed []collect.ScopeEnumeration) []collect.ScopeEnumeration {
	var out []collect.ScopeEnumeration
	for _, se := range completed {
		if sc, ok := forget.ParseScope(se.Scope); ok && sc.Family.PerRepository {
			out = append(out, se)
		}
	}
	return out
}
