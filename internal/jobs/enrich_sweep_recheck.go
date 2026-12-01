package jobs

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// recheckResourceBatch is the most resources one ByResourceIDs read names.
const recheckResourceBatch = 500

type resourceFindingReader interface {
	ByResourceIDs(ctx context.Context, ids []string) ([]finding.Finding, error)
}

// recheckChangedResources replaces a drift walk when the graph can name the
// resources whose exposure, internet reach or privilege-escalation count
// changed since the last pass: only the open findings on those resources can
// have a different graph fingerprint. They are recorded as one change batch,
// which EnrichChangesWorker admits and the change gate then scores or skips.
//
// It reports whether the walk may be skipped. Anything short of every such
// finding durably offered returns false and the caller walks.
func (w *EnrichSweepWorker) recheckChangedResources(ctx context.Context) bool {
	resourceIDs, generation, ok := w.gate.changedSince()
	if !ok {
		return false
	}
	reader, canRead := w.findings.(resourceFindingReader)
	recorder, canRecord := w.findings.(findingChangeRecorder)
	queue := changeQueueFromContext(ctx)
	if !canRead || !canRecord || queue == nil {
		return false
	}
	offered, err := offerResourceFindings(ctx, reader, recorder, queue, resourceIDs, uuid.NewString())
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Int("resources", len(resourceIDs)).
			Msg("enrich sweep: rechecking changed resources failed; walking the corpus instead")
		return false
	}
	w.gate.rechecked(generation)
	log.FromContext(ctx).Info().Int("resources", len(resourceIDs)).Int("findings", offered).
		Msg("enrich sweep skipped: rechecking only findings on resources whose graph signals changed")
	return true
}

// offerResourceFindings records every open finding on the resources as one
// change batch and starts the job that admits it. It returns how many were
// offered. Recording and starting are both required: a recorded batch nobody
// pages is not an offer.
func offerResourceFindings(ctx context.Context, reader resourceFindingReader, recorder findingChangeRecorder, queue changeQueue, resourceIDs []string, batch string) (int, error) {
	var refs []finding.ObservedRef
	// ByResourceIDs refuses a result over its row guard, and how many findings
	// a resource has is not known in advance: 500 resources of 300 findings
	// each are three times the guard. A refused read is retried with half the
	// resources, down to one, and the smaller size is kept for the rest.
	size := recheckResourceBatch
	for start := 0; start < len(resourceIDs); {
		end := min(start+size, len(resourceIDs))
		rows, err := reader.ByResourceIDs(ctx, resourceIDs[start:end])
		if errors.Is(err, finding.ErrResultTooLarge) && end-start > 1 {
			size = (end - start + 1) / 2
			continue
		}
		if err != nil {
			return 0, fmt.Errorf("offerResourceFindings: %w", err)
		}
		start = end
		for _, f := range rows {
			if !f.Resolved() {
				refs = append(refs, finding.ObservedRef{ID: f.ID, Source: f.Source})
			}
		}
	}
	if len(refs) == 0 {
		return 0, nil
	}
	if err := recorder.RecordFindingChanges(ctx, batch, refs); err != nil {
		return 0, fmt.Errorf("offerResourceFindings: %w", err)
	}
	if err := queue.Start(ctx, batch); err != nil {
		return 0, fmt.Errorf("offerResourceFindings: %w", err)
	}
	return len(refs), nil
}
