// Package jobs — how a connector sync records its findings.
//
// A collector returns every finding at once, unless it streams them
// (sync_stream.go), and they are most of what a sync holds. Nothing after the
// write needs a finding's payload, only its ID, so they are recorded in chunks
// and each chunk is released as soon as it is stored.
package jobs

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// findingRecordChunk bounds one RecordObservedChanges call of a sync. It is
// that call's own stored-version read batch, so a chunk is one read and one
// write.
const findingRecordChunk = 10000

// recordedFindings is what a sync keeps of the findings it recorded: what to
// offer for enrichment and which IDs it emitted, without the payloads.
type recordedFindings struct {
	changes finding.ObservedChanges
	emitted map[string]bool
	count   int
	// moved and alerts carry a re-keyed resource's findings' suppressions
	// and alert episodes (carryMovedFindings); nil carries none.
	moved  map[string]string
	alerts alertStateCarrier
}

// record stores found chunk by chunk and zeroes each chunk once it is stored,
// so found holds no payload afterwards. A non-empty provenance is stamped on
// each chunk before it is stored (stampFindingProvenance); a nil carrier
// carries no suppressions.
//
// An error stops at the failing chunk with the earlier chunks already written.
// That is safe only while the caller treats the sweep as failed: an observation
// is an idempotent upsert the retry repeats, but nothing may be resolved for
// its absence from a sweep that was not recorded whole. The retry reads the
// stored chunks as unchanged and reports no change for them, so the caller
// must offer r.changes for enrichment whether or not this returned an error.
func (r *recordedFindings) record(ctx context.Context, rec findingRecorder, carrier SuppressionCarrier, found []finding.Finding, diff finding.ObservationDiff, provenance string) error {
	for start := 0; start < len(found); start += findingRecordChunk {
		chunk := found[start:min(start+findingRecordChunk, len(found))]
		if provenance != "" {
			stampFindingProvenance(chunk, provenance)
		}
		changes, err := rec.RecordObservedChanges(ctx, chunk, diff)
		if err != nil {
			return fmt.Errorf("record findings: %w", err)
		}
		carrySuppressions(ctx, carrier, chunk)
		carryMovedFindings(ctx, carrier, r.alerts, r.moved, chunk)
		r.changes.Append(changes)
		if r.emitted == nil {
			r.emitted = make(map[string]bool, len(found))
		}
		for _, f := range chunk {
			r.emitted[f.ID] = true
		}
		r.count += len(chunk)
		clear(chunk)
	}
	return nil
}

// findingIDs is the emitted-ID set of findings whose payloads the caller keeps.
func findingIDs(found []finding.Finding) map[string]bool {
	ids := make(map[string]bool, len(found))
	for _, f := range found {
		ids[f.ID] = true
	}
	return ids
}
