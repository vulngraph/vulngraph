package respond

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// An insufficient band with no outcome history reads as a cold start, one
// with some history as thin, and a row that does not say as unknown, never
// as a cold start.
func TestListDecisions_ConfidenceReason(t *testing.T) {
	tests := []struct {
		details string
		want    string
	}{
		{`{"confidence_band":"insufficient","sample_count":0}`, "cold_start"},
		{`{"confidence_band":"insufficient","sample_count":2}`, "thin_history"},
		{`{"confidence_band":"medium","sample_count":9}`, "measured"},
		{`{"confidence_band":"insufficient"}`, "unknown"},
		{`{"sample_count":0}`, "unknown"},
		{`not json`, "unknown"},
	}
	for _, tc := range tests {
		h := NewHandler(&fakeDecisionLister{events: []AuditEvent{
			{ID: "1", TS: time.Unix(0, 0).UTC(), Action: "decision", TargetID: "f1", Details: tc.details},
		}}, fakeFindings{})
		rec := httptest.NewRecorder()
		h.ListDecisions(rec, httptest.NewRequest(http.MethodGet, "/api/decisions", nil))
		require.Equal(t, http.StatusOK, rec.Code)
		var page struct {
			Items []map[string]any `json:"items"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &page))
		require.Len(t, page.Items, 1)
		require.Equal(t, tc.want, page.Items[0]["confidence_reason"], tc.details)
	}
}

func TestDecisionsSummaryAdd_ConfidenceReasons(t *testing.T) {
	s := DecisionsSummary{ActionClasses: map[string]int{}, ConfidenceBands: map[string]int{},
		EscalationReasons: map[string]int{}, ConfidenceReasons: map[string]int{}}
	s.Add(ClassCount{ActionClass: "remediate", ConfidenceBand: "insufficient", EscalationReason: EscalationInsufficientConfidence, SamplesKnown: true, N: 258})
	s.Add(ClassCount{ActionClass: "remediate", ConfidenceBand: "insufficient", EscalationReason: EscalationInsufficientConfidence, SamplesKnown: true, AnySamples: true, N: 4})
	s.Add(ClassCount{ActionClass: "isolate", ConfidenceBand: "insufficient", EscalationReason: "policy_blocked", SamplesKnown: true, N: 3})
	s.Add(ClassCount{ActionClass: "modify", ConfidenceBand: "high", SamplesKnown: true, AnySamples: true, N: 5})
	s.Add(ClassCount{ActionClass: "modify", ConfidenceBand: "insufficient", EscalationReason: EscalationInsufficientConfidence, N: 2})

	require.Equal(t, map[string]int{"cold_start": 261, "thin_history": 4, "measured": 5, "unknown": 2}, s.ConfidenceReasons)
	require.Equal(t, 258, s.ColdStartEscalations, "only insufficient_confidence escalations with no history at all")
	require.Equal(t, 264, s.EscalationReasons[EscalationInsufficientConfidence])
	require.Equal(t, 267, s.ConfidenceBands["insufficient"])
}

func TestDecisionsSummary_CarriesConfidenceReasons(t *testing.T) {
	h := NewHandler(&fakeDecisionLister{summary: DecisionsSummary{
		Total: 260, Escalated: 258,
		ConfidenceReasons:    map[string]int{"cold_start": 258, "measured": 2},
		ColdStartEscalations: 258,
	}}, fakeFindings{})
	rec := httptest.NewRecorder()
	h.DecisionsSummary(rec, httptest.NewRequest(http.MethodGet, "/api/decisions/summary", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var got map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.EqualValues(t, 258, got["cold_start_escalations"])
	require.EqualValues(t, map[string]any{"cold_start": 258.0, "measured": 2.0}, got["confidence_reasons"])
}
