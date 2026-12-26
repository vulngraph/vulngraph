package jobs

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// changeLogChunk bounds one ByIDs read of the pre-write versions, so a mass
// change never issues one huge IN clause. maxChangeLogAssets bounds the diff
// work of one sweep; an asset past it gets a history gap row instead of its
// changes, so its history never reads as complete with stale values on top.
const (
	changeLogChunk     = 200
	maxChangeLogAssets = 5000
)

// writeAssetChangeLog computes per-field diffs for assets that existed and
// changed this sweep, and appends them to the asset change-log audit table.
// An asset whose earlier version was not diffed (past the sweep's budget, a
// failed read, or no stored row) gets an asset.HistoryGap row, which every
// reader shows as an incomplete history. Best-effort: a failure here never
// affects the sync itself.
func (w *SyncWorker) writeAssetChangeLog(ctx context.Context, connectorID string, current []asset.Asset, changedExistingIDs []string) {
	if len(changedExistingIDs) == 0 {
		return
	}
	newByID := make(map[string]asset.Asset, len(current))
	for _, a := range current {
		newByID[a.ID] = a
	}
	diffed := changedExistingIDs
	var changes []asset.FieldChange
	if len(diffed) > maxChangeLogAssets {
		reason := fmt.Sprintf("%d assets changed in this sweep and only %d were diffed, so this sweep's changes to this asset were not recorded",
			len(changedExistingIDs), maxChangeLogAssets)
		for _, id := range diffed[maxChangeLogAssets:] {
			changes = append(changes, asset.HistoryGap(id, reason))
		}
		diffed = diffed[:maxChangeLogAssets]
	}
	for start := 0; start < len(diffed); start += changeLogChunk {
		chunk := diffed[start:min(start+changeLogChunk, len(diffed))]
		changes = append(changes, w.diffChangeLogChunk(ctx, connectorID, chunk, newByID)...)
	}
	if err := w.assets.WriteChangeLog(ctx, connectorID, changes); err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("connector_id", connectorID).
			Msg("sync: change-log write failed")
	}
}

// diffChangeLogChunk diffs one chunk of changed assets against their stored
// versions. An asset whose stored version could not be read gets a history
// gap row, never silence.
func (w *SyncWorker) diffChangeLogChunk(ctx context.Context, connectorID string, ids []string, newByID map[string]asset.Asset) []asset.FieldChange {
	oldAssets, err := w.assets.ByIDs(ctx, ids)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("connector_id", connectorID).
			Msg("sync: change-log old-asset fetch failed; history gaps recorded")
		oldAssets = nil
	}
	oldByID := make(map[string]asset.Asset, len(oldAssets))
	for _, a := range oldAssets {
		oldByID[a.ID] = a
	}
	var out []asset.FieldChange
	for _, id := range ids {
		next, ok := newByID[id]
		if !ok {
			continue
		}
		old, ok := oldByID[id]
		if !ok {
			out = append(out, asset.HistoryGap(id, "the asset's earlier version could not be read, so this sweep's changes to it were not recorded"))
			continue
		}
		out = append(out, asset.DiffFields(old, next)...)
	}
	return out
}
