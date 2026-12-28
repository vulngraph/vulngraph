package jobs

import (
	"context"
	"fmt"
	"sort"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/supersede"
	"github.com/vulngraph/vulngraph/internal/scanner/pkginventory"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Carry-over of human state across the distro re-key (ADR 057): a package
// keyed before its release joined the purl raises the same check again on the
// release-scoped purl, under a new finding id. Before a producer records such
// a finding (and before its enrichment can alert), the old finding's
// suppression, verdict, notes, alert state, reasoning and code-fix links are
// copied to it, once per (old, new) pair (supersede.Service). The old finding
// stays open until its node's departure is proven, then resolves withdrawn
// (splitRekeyed); its superseded_by link names where it went.
//
// The step is idempotent and needs no enqueue: every producer re-observes its
// findings on each run, and a pair whose carry failed is still unrecorded, so
// the next re-observation carries it. A failed carry fails the record, so a
// new finding is never written without the state it inherits.

// supersessionCarrier is supersede.Service.
type supersessionCarrier interface {
	Unrecorded(ctx context.Context, pairs []supersede.Pair) ([]supersede.Pair, error)
	Carry(ctx context.Context, pairs []supersede.Pair) (supersede.Carried, error)
}

// findingsByID reads findings by id; finding.Service implements it.
type findingsByID interface {
	ByIDs(ctx context.Context, ids []string) ([]finding.Finding, error)
}

// rekeyCarry is the carry-over a producer runs before it records. A zero
// value carries nothing.
type rekeyCarry struct {
	carrier  supersessionCarrier
	findings findingsByID
}

// rekeyCarryFor wires the carry-over from the worker deps; either service
// absent carries nothing (a typed-nil pointer in an interface would read as
// wired).
func rekeyCarryFor(deps Deps) rekeyCarry {
	if deps.Supersede == nil || deps.Findings == nil {
		return rekeyCarry{}
	}
	return rekeyCarry{carrier: deps.Supersede, findings: deps.Findings}
}

// predecessorID is the id the same check had on the package before its
// release joined the purl: a supply-chain package finding is
// DeterministicID(check, purl) and a fleet finding DeterministicID("vm-fleet",
// check, purl, fleet). ok is false for a finding on any other resource, or one
// whose id is not the one its producer derives (nothing to map it from).
func predecessorID(f finding.Finding) (string, bool) {
	switch {
	case f.Source == "supply_chain" && f.ResourceType == "package":
		legacy, qualified := pkginventory.WithoutDistro(f.ResourceID)
		if !qualified || f.ID != dbutil.DeterministicID(f.CheckID, f.ResourceID) {
			return "", false
		}
		return dbutil.DeterministicID(f.CheckID, legacy), true
	case f.Source == vmVulnSource:
		purl := f.Metadata["purl"]
		legacy, qualified := pkginventory.WithoutDistro(purl)
		fleet := f.Metadata["fleet_kind"] + ":" + f.Metadata["fleet_id"]
		if !qualified || f.ID != dbutil.DeterministicID("vm-fleet", f.CheckID, purl, fleet) {
			return "", false
		}
		return dbutil.DeterministicID("vm-fleet", f.CheckID, legacy, fleet), true
	}
	return "", false
}

// pairsOf maps each re-keyed finding to its predecessor's id, one pair per
// new finding: a node two releases shared splits into one pair per release.
func pairsOf(findings []finding.Finding) []supersede.Pair {
	var out []supersede.Pair
	for _, f := range findings {
		if old, ok := predecessorID(f); ok {
			out = append(out, supersede.Pair{OldID: old, NewID: f.ID})
		}
	}
	return out
}

// carry copies the human state of each finding's predecessor to it. Pairs
// already carried and predecessors that were never recorded are skipped:
// nothing is copied that a person did not attach.
func (c rekeyCarry) carry(ctx context.Context, findings []finding.Finding) error {
	if c.carrier == nil {
		return nil
	}
	pairs, err := c.carrier.Unrecorded(ctx, pairsOf(findings))
	if err != nil || len(pairs) == 0 {
		return wrapCarry(err)
	}
	return c.carryKnown(ctx, pairs)
}

// sweep carries the pairs a complete listing of open findings found, both
// ends listed (open): refresh_osv's reconcile runs it every run, before it
// withdraws a predecessor, so a carry an earlier record lost is re-found.
func (c rekeyCarry) sweep(ctx context.Context, pairs []supersede.Pair, listed map[string]bool) error {
	if c.carrier == nil {
		return nil
	}
	var open []supersede.Pair
	for _, p := range pairs {
		if listed[p.OldID] {
			open = append(open, p)
		}
	}
	pending, err := c.carrier.Unrecorded(ctx, open)
	if err != nil || len(pending) == 0 {
		return wrapCarry(err)
	}
	got, err := c.carrier.Carry(ctx, pending)
	if err != nil {
		return wrapCarry(err)
	}
	log.FromContext(ctx).Info().Interface("carried", got).
		Msg("rekey: human state carried by the reconcile sweep")
	return nil
}

// carryKnown carries the pairs whose predecessor exists.
func (c rekeyCarry) carryKnown(ctx context.Context, pairs []supersede.Pair) error {
	seen := map[string]bool{}
	var oldIDs []string
	for _, p := range pairs {
		if !seen[p.OldID] {
			seen[p.OldID] = true
			oldIDs = append(oldIDs, p.OldID)
		}
	}
	sort.Strings(oldIDs)
	stored := map[string]bool{}
	for start := 0; start < len(oldIDs); start += departureBatch {
		rows, err := c.findings.ByIDs(ctx, oldIDs[start:min(start+departureBatch, len(oldIDs))])
		if err != nil {
			return wrapCarry(err)
		}
		for _, f := range rows {
			stored[f.ID] = true
		}
	}
	var known []supersede.Pair
	for _, p := range pairs {
		if stored[p.OldID] {
			known = append(known, p)
		}
	}
	if len(known) == 0 {
		return nil
	}
	got, err := c.carrier.Carry(ctx, known)
	if err != nil {
		return wrapCarry(err)
	}
	if got.Pairs > 0 {
		log.FromContext(ctx).Info().Interface("carried", got).
			Msg("rekey: human state carried to the release-scoped findings that supersede re-keyed ones")
	}
	return nil
}

func wrapCarry(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("carry re-keyed state: %w", err)
}
