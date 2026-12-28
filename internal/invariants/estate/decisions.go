package estate

import (
	"context"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
)

const DecisionAuditID = "acme-decision-audit"

// DecisionStore is the reasoning cache's write API: the only way the suite
// seeds pending decisions (never raw SQL).
type DecisionStore interface {
	Put(ctx context.Context, e reasoncache.Entry) error
}

// SeedDecisions parks one decision for approval on each of the decision
// findings in [from, to). Decision i is decided i minutes after the first,
// so decision 0, on the critical finding, is the oldest.
func SeedDecisions(ctx context.Context, store DecisionStore, from, to int, base time.Time) error {
	for i := from; i < to; i++ {
		e := reasoncache.Entry{
			FindingID:        DecisionFindingID(i),
			Fingerprint:      fmt.Sprintf("acme-fixture-%04d", i),
			ActionClass:      "remediate",
			Summary:          "Synthetic decision for the invariant suite",
			Rationale:        "Seeded by the invariant suite to fill the queue to its cap.",
			Outcome:          "parked_for_approval",
			ConfidenceBand:   "insufficient",
			BlastRadius:      1,
			BlastRadiusKnown: true,
			SafetyBand:       "caution",
			DecidedAt:        base.Add(time.Duration(i) * time.Minute),
			EscalationReason: "insufficient_confidence",
		}
		if err := store.Put(ctx, e); err != nil {
			return fmt.Errorf("SeedDecisions %d: %w", i, err)
		}
	}
	return nil
}
