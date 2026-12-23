// Package jobs — a sync whose collector streams its findings.
//
// A collect.FindingStreamer hands its findings over in batches while it
// collects, and each batch is recorded and released before the next arrives.
// That is before the sync knows which assets changed, whether the sweep is a
// no-change one, or whether the collection succeeded. So a batch is recorded as
// a no-change sweep records provider findings, with no asset treated as
// changed, and what the asset diff would have added is offered for enrichment
// once the diff is known (changedAssetsToOffer).
//
// Recording before the collector's error and Result.Partial are known is safe
// only because an observation is an idempotent upsert and every step that
// resolves a finding for its absence runs after the collection returned no
// error, behind its own completeness guard.
package jobs

import (
	"context"

	"github.com/google/uuid"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// streamedFindings is what a sync knows of the findings its collector streamed.
// The zero value is a collector that returned them in its Result.
type streamedFindings struct {
	used bool
	// recorded is how many were stored; largestBatch is the most the collector
	// handed over at once.
	recorded, largestBatch int
	// allNew reports that no streamed finding had a stored version.
	allNew bool
}

// collectInventory runs the connector's collector. The findings of a
// collect.FindingStreamer are recorded into recorded as they arrive and are not
// in the Result; any other collector returns them there.
//
// The collector's error is returned as it came: it is stored on the connector
// and shown to whoever owns it.
func collectInventory(ctx, collectCtx context.Context, collector collect.Collector, cfg map[string]string, recorded *recordedFindings, rec findingRecorder, carrier SuppressionCarrier, connectorID string) (collect.Result, streamedFindings, error) {
	streamer, ok := collector.(collect.FindingStreamer)
	if !ok {
		res, err := collector.Collect(collectCtx, cfg)
		if verifyErr := collect.RequireKubernetesIdentity(ctx); verifyErr != nil {
			if err == nil {
				err = verifyErr
			}
			res = collect.Result{}
		}
		return res, streamedFindings{}, err
	}
	stream := streamedFindings{used: true}
	diff := observationDiff(map[string]bool{})
	var emitErr error
	res, err := streamer.CollectStream(collectCtx, cfg, func(batch []finding.Finding) error {
		if emitErr != nil {
			return emitErr
		}
		if emitErr = collect.RequireKubernetesIdentity(ctx); emitErr != nil {
			return emitErr
		}
		stream.largestBatch = max(stream.largestBatch, len(batch))
		emitErr = recorded.record(ctx, rec, carrier, batch, diff, connectorID)
		return emitErr
	})
	// A collector that swallowed emit's error returned a Result whose findings
	// were not all stored. The sync must fail, or the reconciles would resolve
	// the stored findings missing from the emitted set.
	if err == nil {
		err = emitErr
	}
	if verifyErr := collect.RequireKubernetesIdentity(ctx); verifyErr != nil {
		if err == nil {
			err = verifyErr
		}
		res = collect.Result{}
	}
	stream.recorded = recorded.count
	stream.allNew = len(recorded.changes.New) == recorded.count
	return res, stream, err
}

// offer offers for enrichment what has been recorded so far and forgets it, so
// a later offer of the same accumulator cannot repeat it.
func (r *recordedFindings) offer(ctx context.Context, rec findingChangeRecorder) {
	enqueueObservedChanges(ctx, rec, r.changes)
	r.changes = finding.ObservedChanges{}
}

// changedAssetsToOffer lists the collected assets whose streamed findings must
// be offered for enrichment now that the asset diff is known: every asset that
// changed. A nil changed means the asset diff failed, so every asset is listed.
//
// An asset that is new to this sweep is left out only when every streamed
// finding was itself new (allNew): those were offered as new. Otherwise some
// streamed finding was already stored, which is what an earlier attempt that
// failed after recording leaves behind: findings stored and scored before
// their asset existed, read as unchanged by this attempt.
func changedAssetsToOffer(assets []asset.Asset, changed map[string]bool, stored map[string]connector.StoredAssetHash, allNew bool) []string {
	var ids []string
	for _, a := range assets {
		_, existed := stored[a.ID]
		if changed == nil || (changed[a.ID] && (existed || !allNew)) {
			ids = append(ids, a.ID)
		}
	}
	return ids
}

// changedAssetFindings is the slice of finding.Service that offers the findings
// on changed assets.
type changedAssetFindings interface {
	resourceFindingReader
	findingChangeRecorder
}

// offerChangedAssetFindings offers the open findings on assetIDs for
// enrichment. A streamed finding was recorded before its asset was known to
// have changed, so its own unchanged row said nothing, while the asset's
// attributes feed its score.
//
// Best-effort, like every enrichment offer of a sync: the hashes that mark
// these assets as changed advance only when the whole sync succeeds, so a
// failed sync offers them again, and a failed offer leaves the findings with
// their previous scores until the enrichment freshness backstop.
func offerChangedAssetFindings(ctx context.Context, findings changedAssetFindings, queue changeQueue, assetIDs []string) {
	if len(assetIDs) == 0 {
		return
	}
	logger := log.FromContext(ctx)
	if queue == nil {
		logger.Warn().Int("assets", len(assetIDs)).
			Msg("sync: no durable enrichment admission; findings on changed assets were not offered")
		return
	}
	offered, err := offerResourceFindings(ctx, findings, findings, queue, assetIDs, uuid.NewString())
	if err != nil {
		logger.Error().Err(err).Int("assets", len(assetIDs)).
			Msg("sync: offering the findings on changed assets failed; they keep their scores until the freshness backstop")
		return
	}
	logger.Debug().Int("assets", len(assetIDs)).Int("findings", offered).
		Msg("sync: offered the findings on changed assets for enrichment")
}
