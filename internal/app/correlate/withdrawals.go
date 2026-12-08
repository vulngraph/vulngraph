package correlate

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// The cutoff predates every inventory read. Only a full sweep with complete
// evidence may remove older edge versions after publication.
type withdrawals struct {
	start        time.Time
	matched      map[string]bool
	matchedBytes int
	refused      bool
}

func beginWithdrawals() *withdrawals {
	return &withdrawals{start: time.Now(), matched: make(map[string]bool)}
}

func (w *withdrawals) emitted(e asset.Edge) {
	if w != nil && e.EdgeType == EdgeExposedToInternet && e.DstID == "internet" && w.matched[e.SrcID] {
		w.matchedBytes -= len(e.SrcID)
		delete(w.matched, e.SrcID)
	}
}

// Probe only observed withdrawals, in primary-key batches. An estate of
// public or unread assets sends no queries. A failed or oversized pass may
// still publish its positive edges but must not publish a partial deletion.
func (w *withdrawals) observe(ctx context.Context, store assetStore, r Rule, g Graph) {
	reporter, ok := r.(WithdrawalReporter)
	if w == nil || w.refused || !ok {
		return
	}
	// Graph iteration is unordered. Sorting a bounded window before splitting
	// it into probes keeps neighboring source IDs in the same primary-key read.
	const windowRows = 16 * asset.ExposureLookupRows
	var window []string
	bytes := 0
	flush := func() {
		slices.Sort(window)
		for batch := range slices.Chunk(slices.Compact(window), asset.ExposureLookupRows) {
			if !w.probe(ctx, store, batch) {
				w.refused = true
				return
			}
		}
		window = window[:0]
		bytes = 0
	}
	for id := range reporter.Withdrawals(g) {
		if len(id) > asset.ExposureLookupBytes {
			log.FromContext(ctx).Warn().Msg("correlate: oversized exposure identity; skipping retraction")
			w.refused = true
			return
		}
		if len(window) == windowRows || bytes+len(id) > asset.ExposureLookupBytes {
			flush()
			if w.refused {
				return
			}
		}
		window = append(window, id)
		bytes += len(id)
	}
	flush()
}

func (w *withdrawals) probe(ctx context.Context, store assetStore, candidates []string) bool {
	ids, err := store.StaleExposureSources(ctx, w.start, candidates)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("correlate: exposure withdrawal lookup failed; skipping retraction")
		return false
	}
	for _, id := range ids {
		if w.matched[id] {
			continue
		}
		if len(w.matched) >= asset.ExposureRetractionLimit || w.matchedBytes+len(id) > asset.ExposureLookupBytes {
			log.FromContext(ctx).Warn().Int("matched", len(w.matched)).Int("id_bytes", w.matchedBytes).Msg("correlate: exposure withdrawal budget exceeded; skipping retraction")
			return false
		}
		w.matched[id] = true
		w.matchedBytes += len(id)
	}
	return true
}

func (w *withdrawals) retract(ctx context.Context, store assetStore) error {
	if w != nil && w.refused {
		return errors.New("correlate: exposure withdrawal lookup incomplete")
	}
	if w == nil || len(w.matched) == 0 {
		return nil
	}
	ids := slices.Sorted(maps.Keys(w.matched))
	logger := log.FromContext(ctx)
	if err := store.RetractExposure(ctx, ids, w.start); err != nil {
		logger.Warn().Err(err).Msg("correlate: retracting withdrawn exposures failed — they age out instead")
		return fmt.Errorf("correlate: retract exposure: %w", err)
	}
	logger.Info().Int("retracted", len(ids)).Strs("sample_asset_ids", ids[:min(len(ids), demotionLogSample)]).Msg("correlate: retracted exposure edges of assets observed without public access")
	return nil
}
