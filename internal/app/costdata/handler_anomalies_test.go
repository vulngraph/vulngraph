package costdata

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestAnomalies_CollectionCoverage(t *testing.T) {
	for _, tc := range []struct {
		name    string
		run     RunState
		outcome string
		stored  int
		known   bool
	}{
		{"never ran", RunState{}, "", 0, false},
		{"disabled", RunState{Known: true}, OutcomeOK, 1, false},
		{"denied with old rows", RunState{Known: true, Enabled: true}, OutcomePermissionDenied, 1, false},
		{"empty with old rows", RunState{Known: true, Enabled: true}, OutcomeEmpty, 1, false},
		{"no rows", RunState{Known: true, Enabled: true}, OutcomeOK, 0, false},
		{"collected", RunState{Known: true, Enabled: true}, OutcomeOK, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := &fakeRepo{run: tc.run, statuses: map[string]CollectStatus{"c1": {ConnectorID: "c1", Outcome: tc.outcome}}, counts: map[string]SnapshotCount{"c1": {Rows: tc.stored, LastCollectedAt: time.Now(), LatestPeriod: time.Now().Add(-24 * time.Hour)}}}
			rec := httptest.NewRecorder()
			NewHandler(NewService(repo)).Anomalies(rec, httptest.NewRequest(http.MethodGet, "/api/cost/anomalies?connector_id=c1", nil))
			require.Equal(t, http.StatusOK, rec.Code)
			var got AnomaliesResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
			require.Equal(t, tc.known, got.CollectionKnown)
			if tc.known {
				require.Empty(t, got.UncoveredConnectors)
			} else {
				require.Equal(t, []string{"c1"}, got.UncoveredConnectors)
			}
		})
	}
}
