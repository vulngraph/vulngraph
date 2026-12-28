package asset

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

// GET /api/assets/{id}/changes says when a sweep's changes went unrecorded
// (complete false) and marks a first-recorded tag, as get_asset_context does.
func TestChanges_SaysIncompleteAndFirstRecorded(t *testing.T) {
	repo := changeLogRepo{fakeRepo: newFakeRepo(), changes: []FieldChange{
		HistoryGap("role", "6000 assets changed in this sweep and only 5000 were diffed"),
		{Field: "tag:Environment", NewValue: "prod"},
		{Field: "name", OldValue: "a", NewValue: "b"},
	}}
	req := httptest.NewRequest(http.MethodGet, "/api/assets/role/changes", nil)
	req.SetPathValue("id", "role")
	rec := httptest.NewRecorder()
	NewHandler(NewService(repo), nil).Changes(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	var body struct {
		Complete bool `json:"complete"`
		Changes  []struct {
			Field         string `json:"field"`
			FirstRecorded bool   `json:"first_recorded"`
		} `json:"changes"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.False(t, body.Complete)
	require.Len(t, body.Changes, 3)
	require.Equal(t, HistoryGapField, body.Changes[0].Field)
	require.True(t, body.Changes[1].FirstRecorded)
	require.False(t, body.Changes[2].FirstRecorded)
}

func TestChanges_ReportsTruncatedHistory(t *testing.T) {
	changes := make([]FieldChange, 101)
	for i := range changes {
		changes[i] = FieldChange{Field: "name", OldValue: "a", NewValue: "b"}
	}
	repo := changeLogRepo{fakeRepo: newFakeRepo(), changes: changes}
	req := httptest.NewRequest(http.MethodGet, "/api/assets/role/changes", nil)
	req.SetPathValue("id", "role")
	rec := httptest.NewRecorder()
	NewHandler(NewService(repo), nil).Changes(rec, req)
	var body struct {
		Truncated bool             `json:"truncated"`
		Changes   []changeResponse `json:"changes"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.True(t, body.Truncated)
	require.Len(t, body.Changes, 100)
}
