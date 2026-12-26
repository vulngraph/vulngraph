package jobs

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type changeLogCaptureRepo struct {
	asset.Repo
	readIDs     []string
	byIDsCalls  []int
	byIDsErr    error
	connectorID string
	changes     []asset.FieldChange
}

func (r *changeLogCaptureRepo) ByIDs(_ context.Context, ids []string) ([]asset.Asset, error) {
	r.byIDsCalls = append(r.byIDsCalls, len(ids))
	if r.byIDsErr != nil {
		return nil, r.byIDsErr
	}
	r.readIDs = append(r.readIDs, ids...)
	out := make([]asset.Asset, len(ids))
	for i, id := range ids {
		out[i] = asset.Asset{ID: id, Name: "before"}
	}
	return out, nil
}
func (r *changeLogCaptureRepo) WriteChangeLog(_ context.Context, connectorID string, changes []asset.FieldChange) error {
	r.connectorID = connectorID
	r.changes = append(r.changes, changes...)
	return nil
}

// A CIEM re-stamp changed ~4,500 roles in one sweep; the log diffed the first
// 200 and dropped the rest with no sign, so a role's newest rows read as
// current while its live metadata had moved on. Every changed asset is either
// diffed, in bounded reads, or gets a gap row that marks its history
// incomplete.
func TestSyncChangeLogDiffsInChunksAndMarksTheRestAsGaps(t *testing.T) {
	repo := &changeLogCaptureRepo{}
	worker := &SyncWorker{assets: asset.NewService(repo)}
	n := maxChangeLogAssets + 300
	ids := make([]string, n)
	current := make([]asset.Asset, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("changed-%05d", i)
		current[i] = asset.Asset{ID: ids[i], Name: "after"}
	}
	worker.writeAssetChangeLog(t.Context(), "connector", current, ids)
	require.Equal(t, ids[:maxChangeLogAssets], repo.readIDs, "every asset within the budget is diffed")
	require.Len(t, repo.byIDsCalls, maxChangeLogAssets/changeLogChunk)
	for _, size := range repo.byIDsCalls {
		require.LessOrEqual(t, size, changeLogChunk, "each read stays bounded")
	}
	require.Equal(t, "connector", repo.connectorID)
	require.Len(t, repo.changes, n)
	byAsset := map[string]asset.FieldChange{}
	for _, c := range repo.changes {
		byAsset[c.AssetID] = c
	}
	require.Equal(t, asset.FieldChange{AssetID: ids[0], Field: "name", OldValue: "before", NewValue: "after"}, byAsset[ids[0]])
	require.Equal(t, "name", byAsset[ids[maxChangeLogAssets-1]].Field, "the 201st asset is diffed too")
	gap := byAsset[ids[n-1]]
	require.Equal(t, asset.HistoryGapField, gap.Field, "an undiffed asset's history says it is incomplete")
	require.NotEmpty(t, gap.NewValue)
}

// A failed read of the earlier versions records gaps, never silence.
func TestSyncChangeLogFailedReadRecordsGaps(t *testing.T) {
	repo := &changeLogCaptureRepo{byIDsErr: errors.New("clickhouse: timeout")}
	worker := &SyncWorker{assets: asset.NewService(repo)}
	worker.writeAssetChangeLog(t.Context(), "connector", []asset.Asset{{ID: "a", Name: "after"}}, []string{"a"})
	require.Len(t, repo.changes, 1)
	require.Equal(t, asset.HistoryGapField, repo.changes[0].Field)
	require.False(t, asset.HistoryComplete(repo.changes))
}
