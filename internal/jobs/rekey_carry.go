package jobs

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/supersede"
	"github.com/vulngraph/vulngraph/internal/obs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Carry-over of human state across the distro re-key (ADR 057): a package
// keyed before its release joined the purl raises the same check again on the
// release-scoped purl, under a new finding id (finding.Predecessor maps it
// back). Before a producer records such a finding, and so before its
// enrichment can alert, each owning domain copies the old finding's
// suppression, verdict, notes, alert mark, reasoning and code-fix links to it,
// the pair is recorded last (supersede.Service), and the new finding's first
// detection is seeded from the old one's, so its age, SLA and sort order
// continue.
//
// A failed carry never blocks the record: the pair stays unrecorded, is
// counted (graph_rekey_carries_total{outcome="failed"}), and is retried by the
// next re-observation and by refresh_osv's reconcile (sweep), which also holds
// back the old finding's withdrawal until its pairs are recorded. A new
// finding whose predecessor was never recorded is marked once, so it never
// pays the lookup again.

// supersessionCarrier is supersede.Service.
type supersessionCarrier interface {
	Lookup(ctx context.Context, pairs []supersede.Pair) ([]supersede.Pair, map[string]time.Time, error)
	MarkNoPredecessor(ctx context.Context, newIDs []string) error
	Carry(ctx context.Context, pairs []supersede.Pair, oldFirstSeen map[string]time.Time) (supersede.Carried, []supersede.Failure)
	Recorded(ctx context.Context, pairs []supersede.Pair) (map[supersede.Pair]bool, error)
}

// findingsByID reads findings by id; finding.Service implements it.
type findingsByID interface {
	ByIDs(ctx context.Context, ids []string) ([]finding.Finding, error)
}

// rekeyObserver counts carry outcomes; *obs.Metrics implements it.
type rekeyObserver interface {
	ObserveRekeyCarry(outcome string, n int)
}

// rekeyCarry is the carry-over a producer runs before it records. A zero
// value carries nothing.
type rekeyCarry struct {
	carrier  supersessionCarrier
	findings findingsByID
	metrics  rekeyObserver
}

// rekeyCarryFor wires the carry-over from the worker deps; either service
// absent carries nothing (a typed-nil pointer in an interface would read as
// wired).
func rekeyCarryFor(deps Deps) rekeyCarry {
	if deps.Supersede == nil || deps.Findings == nil {
		return rekeyCarry{}
	}
	c := rekeyCarry{carrier: deps.Supersede, findings: deps.Findings}
	if deps.Metrics != nil {
		c.metrics = deps.Metrics
	}
	return c
}

func (c rekeyCarry) observe(outcome string, n int) {
	if c.metrics != nil {
		c.metrics.ObserveRekeyCarry(outcome, n)
	}
}

// pairsOf maps each re-keyed finding to its predecessor's id, one pair per
// new finding: a node two releases shared splits into one pair per release.
func pairsOf(findings []finding.Finding) []supersede.Pair {
	var out []supersede.Pair
	for _, f := range findings {
		if old, _, ok := finding.Predecessor(f); ok {
			out = append(out, supersede.Pair{OldID: old, NewID: f.ID})
		}
	}
	return out
}

// firstSeenOf is a finding's first detection, its last detection when that
// was never established.
func firstSeenOf(f finding.Finding) time.Time {
	if f.FirstDetectedAt.Year() > 2000 {
		return f.FirstDetectedAt
	}
	return f.DetectedAt
}

// seed moves each new finding's first detection back to its predecessor's.
func seed(findings []finding.Finding, firstSeen map[string]time.Time) {
	for i := range findings {
		at, ok := firstSeen[findings[i].ID]
		if !ok || at.Year() <= 2000 {
			continue
		}
		if cur := findings[i].FirstDetectedAt; cur.IsZero() || at.Before(cur) {
			findings[i].FirstDetectedAt = at
		}
	}
}

// carry runs before a producer records findings: it seeds each re-keyed
// finding's first detection from its predecessor's, and carries the human
// state of every pair not yet carried. It never fails the record; what it
// could not do is logged, counted, and retried.
func (c rekeyCarry) carry(ctx context.Context, findings []finding.Finding) {
	if c.carrier == nil {
		return
	}
	logger := log.FromContext(ctx)
	pairs := pairsOf(findings)
	pending, firstSeen, err := c.carrier.Lookup(ctx, pairs)
	if err != nil {
		logger.Warn().Err(err).Int("findings", len(pairs)).Msg("rekey: supersessions unreadable; carry retried on the next record")
		c.observe(obs.RekeyFailed, len(pairs))
		return
	}
	seed(findings, firstSeen)
	if len(pending) == 0 {
		return
	}
	stored, err := c.predecessors(ctx, pending)
	if err != nil {
		logger.Warn().Err(err).Int("findings", len(pending)).Msg("rekey: predecessors unreadable; carry retried on the next record")
		c.observe(obs.RekeyFailed, len(pending))
		return
	}
	var known []supersede.Pair
	var orphans []string
	oldFirstSeen := map[string]time.Time{}
	newFirstSeen := map[string]time.Time{}
	for _, p := range pending {
		old, ok := stored[p.OldID]
		if !ok {
			orphans = append(orphans, p.NewID)
			continue
		}
		known = append(known, p)
		oldFirstSeen[p.OldID] = firstSeenOf(old)
		newFirstSeen[p.NewID] = firstSeenOf(old)
	}
	seed(findings, newFirstSeen)
	if err := c.carrier.MarkNoPredecessor(ctx, orphans); err != nil {
		logger.Warn().Err(err).Msg("rekey: no-predecessor marks not written; looked up again on the next record")
	}
	c.observe(obs.RekeyNoPredecessor, len(orphans))
	c.carryPairs(ctx, known, oldFirstSeen)
}

// predecessors reads the predecessors the pairs name, by id.
func (c rekeyCarry) predecessors(ctx context.Context, pairs []supersede.Pair) (map[string]finding.Finding, error) {
	seen := map[string]bool{}
	var ids []string
	for _, p := range pairs {
		if !seen[p.OldID] {
			seen[p.OldID] = true
			ids = append(ids, p.OldID)
		}
	}
	sort.Strings(ids)
	out := map[string]finding.Finding{}
	for start := 0; start < len(ids); start += departureBatch {
		rows, err := c.findings.ByIDs(ctx, ids[start:min(start+departureBatch, len(ids))])
		if err != nil {
			return nil, fmt.Errorf("predecessors: %w", err)
		}
		for _, f := range rows {
			out[f.ID] = f
		}
	}
	return out, nil
}

// carryPairs carries the pairs, logging and counting each failure.
func (c rekeyCarry) carryPairs(ctx context.Context, pairs []supersede.Pair, oldFirstSeen map[string]time.Time) {
	if len(pairs) == 0 {
		return
	}
	got, failed := c.carrier.Carry(ctx, pairs, oldFirstSeen)
	logger := log.FromContext(ctx)
	for _, f := range failed {
		logger.Warn().Err(f.Err).Str("old_id", f.Pair.OldID).Str("new_id", f.Pair.NewID).
			Msg("rekey: human state not carried; the pair stays unrecorded and is retried")
	}
	c.observe(obs.RekeyFailed, len(failed))
	c.observe(obs.RekeyCarried, got.Pairs)
	if got.Pairs > 0 {
		logger.Info().Int("pairs", got.Pairs).Interface("rows", got.Rows).
			Msg("rekey: human state carried to the release-scoped findings that supersede re-keyed ones")
	}
}

// sweep carries the pairs a complete listing of open findings found, both
// ends open (listed, by id): refresh_osv's reconcile runs it every run, so a
// carry an earlier record lost is re-found without an enqueue. It returns
// which of the pairs are recorded once it is done, which is what lets the
// reconcile withdraw a predecessor; an unreadable answer is an error and
// withdraws nothing.
func (c rekeyCarry) sweep(ctx context.Context, pairs []supersede.Pair, listed map[string]time.Time) (map[supersede.Pair]bool, error) {
	if c.carrier == nil {
		return map[supersede.Pair]bool{}, nil
	}
	var open []supersede.Pair
	for _, p := range pairs {
		if _, ok := listed[p.OldID]; ok {
			open = append(open, p)
		}
	}
	// Recorded, not Lookup: a no-predecessor mark is the record path's
	// verdict from a by-id read, and the listing holding the predecessor
	// open outranks it.
	done, err := c.carrier.Recorded(ctx, open)
	if err != nil {
		return nil, fmt.Errorf("sweep: %w", err)
	}
	oldFirstSeen := map[string]time.Time{}
	var carry []supersede.Pair
	for _, p := range open {
		if !done[p] {
			carry = append(carry, p)
			oldFirstSeen[p.OldID] = listed[p.OldID]
		}
	}
	c.carryPairs(ctx, carry, oldFirstSeen)
	recorded, err := c.carrier.Recorded(ctx, open)
	if err != nil {
		return nil, fmt.Errorf("sweep: %w", err)
	}
	return recorded, nil
}
