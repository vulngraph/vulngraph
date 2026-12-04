package correlate

import (
	"context"
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// withdrawals tracks, across one full sweep, which stored internet exposure
// edges the sweep observed withdrawn and did not emit again.
//
// Edges are otherwise never deleted, only left to age out of the freshness
// window, so an exposure that was withdrawn would keep seeding reach for up to
// 48 hours. Retraction needs an observation, never an absence: an asset that
// is missing from the view, or whose public access was not read, keeps its
// edge until it ages out.
//
// A nil *withdrawals does nothing, which is how a partial sweep and a sweep
// that could not read the stored edges skip retraction.
type withdrawals struct {
	start time.Time
	// stale holds assets with a stored exposure edge older than start. The
	// value turns true when the sweep observes the asset withdrawn. Emitting
	// the edge again removes the asset: emission outranks a withdrawal.
	stale map[string]bool
}

// beginWithdrawals reads the stored exposure edges before the view loads, so
// every edge a concurrent partial sweep writes from newer evidence is newer
// than start and survives.
func (s *Service) beginWithdrawals(ctx context.Context) *withdrawals {
	start := time.Now()
	ids, err := s.assets.StaleExposureSources(ctx, start)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("correlate: stored exposure edges unreadable — withdrawn exposures age out instead of being retracted")
		return nil
	}
	if len(ids) == 0 {
		return nil
	}
	w := &withdrawals{start: start, stale: make(map[string]bool, len(ids))}
	for _, id := range ids {
		w.stale[id] = false
	}
	return w
}

func (w *withdrawals) emitted(e asset.Edge) {
	if w != nil && e.EdgeType == EdgeExposedToInternet {
		delete(w.stale, e.SrcID)
	}
}

// observe records a rule's withdrawals against the view it just ran on, and
// the exposure edges it emitted there.
func (w *withdrawals) observe(r Rule, g Graph, emitted []asset.Edge) {
	if w == nil {
		return
	}
	for _, e := range emitted {
		w.emitted(e)
	}
	reporter, ok := r.(WithdrawalReporter)
	if !ok {
		return
	}
	for id := range reporter.Withdrawals(g) {
		if _, stale := w.stale[id]; stale {
			w.stale[id] = true
		}
	}
}

// retract deletes the stored edge of every asset observed withdrawn and not
// emitted again. A failure is logged, not returned: the sweep's edges are
// already published and the stale edge still ages out.
func (w *withdrawals) retract(ctx context.Context, store assetStore) {
	if w == nil {
		return
	}
	var ids []string
	for id, withdrawn := range w.stale {
		if withdrawn {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return
	}
	slices.Sort(ids)
	logger := log.FromContext(ctx)
	if len(ids) > asset.ExposureRetractionLimit {
		logger.Warn().Int("withdrawn", len(ids)).Int("limit", asset.ExposureRetractionLimit).
			Msg("correlate: too many withdrawn exposures to retract in one sweep — they age out instead")
		return
	}
	if err := store.RetractExposure(ctx, ids, w.start); err != nil {
		logger.Warn().Err(err).Int("withdrawn", len(ids)).Msg("correlate: retracting withdrawn exposures failed — they age out instead")
		return
	}
	logger.Info().Int("retracted", len(ids)).Strs("sample_asset_ids", ids[:min(len(ids), demotionLogSample)]).
		Msg("correlate: retracted exposure edges of assets observed without public access")
}
