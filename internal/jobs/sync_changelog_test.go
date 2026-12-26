package jobs

import (
	"context"
	"errors"
	"fmt"
	"slices"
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

// sweepRepo stores the last written row per asset and answers
// LastLoggedValues from the change rows written so far, as ClickHouse would.
type sweepRepo struct {
	asset.Repo
	rows    map[string]asset.Asset
	changes []asset.FieldChange
	lastErr error
}

func (r *sweepRepo) ByIDs(_ context.Context, ids []string) ([]asset.Asset, error) {
	var out []asset.Asset
	for _, id := range ids {
		if a, ok := r.rows[id]; ok {
			out = append(out, a)
		}
	}
	return out, nil
}

func (r *sweepRepo) WriteChangeLog(_ context.Context, _ string, changes []asset.FieldChange) error {
	r.changes = append(r.changes, changes...)
	return nil
}

func (r *sweepRepo) LastLoggedValues(_ context.Context, ids, fields []string) (map[string]map[string]string, error) {
	if r.lastErr != nil {
		return nil, r.lastErr
	}
	out := map[string]map[string]string{}
	for _, c := range r.changes {
		if c.NewValue == "" || !slices.Contains(ids, c.AssetID) || !slices.Contains(fields, c.Field) {
			continue
		}
		if out[c.AssetID] == nil {
			out[c.AssetID] = map[string]string{}
		}
		out[c.AssetID][c.Field] = c.NewValue
	}
	return out, nil
}

// A repo setting read as enabled, then not read by a cut-short sync, then
// read as disabled is one change, enabled → disabled: the unread sweep logs
// nothing, and the next read is diffed against the value last read, never
// against the gap (which would mark Dependabot turned off as first recorded).
func TestSyncChangeLogDiffsAnUnreadSettingAgainstItsLastRead(t *testing.T) {
	repo := &sweepRepo{rows: map[string]asset.Asset{}}
	worker := &SyncWorker{assets: asset.NewService(repo)}
	sweep := func(meta map[string]string) {
		next := asset.Asset{ID: "acme/app", Type: "github_repo", Metadata: meta}
		if _, ok := repo.rows[next.ID]; ok {
			worker.writeAssetChangeLog(t.Context(), "gh", []asset.Asset{next}, []string{next.ID})
		}
		repo.rows[next.ID] = next
	}
	sweep(map[string]string{"default_branch": "main"})
	sweep(map[string]string{"default_branch": "main", "dependabot_alerts": "enabled"})
	require.Len(t, repo.changes, 1)
	require.Equal(t, asset.UnreadPriorValue, repo.changes[0].OldValue, "absence was not a value: the prior is unknown")
	before := len(repo.changes)
	sweep(map[string]string{"default_branch": "main"})
	require.Len(t, repo.changes, before, "a setting the sync did not read is no change")
	sweep(map[string]string{"default_branch": "main", "dependabot_alerts": "disabled"})
	got := repo.changes[before:]
	require.Len(t, got, 1)
	require.Equal(t, "meta:dependabot_alerts", got[0].Field)
	require.Equal(t, "enabled", got[0].OldValue)
	require.Equal(t, "disabled", got[0].NewValue)
	require.False(t, asset.FirstRecorded(got[0]))

	// Read back as it was: no change at all.
	sweep(map[string]string{"default_branch": "main"})
	before = len(repo.changes)
	sweep(map[string]string{"default_branch": "main", "dependabot_alerts": "disabled"})
	require.Len(t, repo.changes, before)

	// A setting read on the asset's FIRST sync is never logged (a new asset's
	// metadata is not diffed). Unread, then read with another value, it has no
	// known prior value: its row says so, never "" → disabled as first
	// recorded. The asset's other changes in that sweep are logged as usual.
	fresh := &sweepRepo{rows: map[string]asset.Asset{}}
	freshWorker := &SyncWorker{assets: asset.NewService(fresh)}
	freshSweep := func(meta map[string]string) {
		next := asset.Asset{ID: "acme/new", Type: "github_repo", Metadata: meta}
		if _, ok := fresh.rows[next.ID]; ok {
			freshWorker.writeAssetChangeLog(t.Context(), "gh", []asset.Asset{next}, []string{next.ID})
		}
		fresh.rows[next.ID] = next
	}
	freshSweep(map[string]string{"default_branch": "main", "dependabot_alerts": "enabled"})
	freshSweep(map[string]string{"default_branch": "main"})
	require.Empty(t, fresh.changes)
	freshSweep(map[string]string{"default_branch": "trunk", "dependabot_alerts": "disabled"})
	require.Len(t, fresh.changes, 2)
	for _, c := range fresh.changes {
		require.False(t, asset.FirstRecorded(c), "%s must not read as first recorded", c.Field)
	}
	require.Equal(t, asset.FieldChange{AssetID: "acme/new", Field: "meta:default_branch", OldValue: "main", NewValue: "trunk"}, fresh.changes[0])
	require.Equal(t, asset.FieldChange{AssetID: "acme/new", Field: "meta:dependabot_alerts", OldValue: asset.UnreadPriorValue, NewValue: "disabled"}, fresh.changes[1])

	// A failed lookup is a history gap, never a first recording.
	sweep(map[string]string{"default_branch": "main"})
	repo.lastErr = errors.New("clickhouse: timeout")
	before = len(repo.changes)
	sweep(map[string]string{"default_branch": "main", "dependabot_alerts": "enabled"})
	require.Len(t, repo.changes[before:], 1)
	require.Equal(t, asset.HistoryGapField, repo.changes[before].Field)
}
