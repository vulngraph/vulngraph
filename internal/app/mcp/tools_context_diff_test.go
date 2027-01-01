package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

type diffViewer struct {
	DriftViewer
	events []asset.DriftViewEvent
	query  asset.DriftViewQuery
	fail   bool
}

func (v *diffViewer) View(_ context.Context, q asset.DriftViewQuery) (asset.DriftView, error) {
	v.query = q
	if v.fail {
		return asset.DriftView{}, errors.New("unavailable")
	}
	return asset.DriftView{Since: 168 * time.Hour, Complete: true, Events: v.events, EventsTotal: len(v.events)}, nil
}
func TestContextDiffFiltersAndRedacts(t *testing.T) {
	v := &diffViewer{events: []asset.DriftViewEvent{
		{DriftEvent: asset.DriftEvent{AssetID: "a", AccountID: "111", Kind: "changed", Field: "name", FindingsKnown: true}},
		{DriftEvent: asset.DriftEvent{AssetID: "a", AccountID: "111", Kind: "changed", Field: "name", FindingsKnown: false, OldValue: "private-repo", Why: "private-name"}},
		{DriftEvent: asset.DriftEvent{AssetID: "a", AccountID: "222", Kind: "new_exposure"}},
		{DriftEvent: asset.DriftEvent{AssetID: "b", AccountID: "222", Kind: "new_exposure"}},
	}}
	h := &Handler{assets: contextAssets{rows: []asset.Asset{{ID: "a", AccountID: "111"}, {ID: "b", AccountID: "222"}}}, driftView: v}
	sc, _ := estatescope.New([]string{"111"})
	out0, err := h.contextDiff(estatescope.With(context.Background(), sc), map[string]any{"asset_ids": []any{"a", "b"}, "since": "7d"})
	require.NoError(t, err)
	out := out0.(contextDiffResult)
	require.True(t, out.Honesty.DriftKnown)
	require.True(t, out.Honesty.Complete)
	require.Equal(t, 1, out.Honesty.TotalMatched)
	require.Equal(t, 1, out.Honesty.FilteredNoiseCount)
	require.Len(t, out.Deltas, 1)
	require.Empty(t, out.Deltas[0].OldValue)
	require.Empty(t, out.Deltas[0].Why)
	require.NotNil(t, v.query.InScope)
	require.True(t, v.query.ShowHidden)
	b, err := json.Marshal(out)
	require.NoError(t, err)
	require.NotContains(t, string(b), "private-repo")
	require.NotContains(t, string(b), "private-name")
	require.True(t, string(b[:11]) == `{"honesty":`)
}
func TestContextDiffUnavailableAndDuration(t *testing.T) {
	h := &Handler{assets: contextAssets{rows: []asset.Asset{{ID: "a"}}}}
	out, err := h.contextDiff(context.Background(), map[string]any{"asset_ids": []any{"a"}})
	require.NoError(t, err)
	require.False(t, out.(contextDiffResult).Honesty.DriftKnown)
	h.driftView = &diffViewer{}
	empty, err := h.contextDiff(context.Background(), map[string]any{"asset_ids": []any{"missing"}})
	require.NoError(t, err)
	require.False(t, empty.(contextDiffResult).Honesty.DriftKnown)
	require.False(t, empty.(contextDiffResult).Honesty.Complete)
	for _, s := range []string{"0d", "31d", "-1h", "nonsense"} {
		_, err = contextDuration(s)
		require.Error(t, err)
	}
	v, err := contextDuration("30d")
	require.NoError(t, err)
	require.Equal(t, 720*time.Hour, v)
}
