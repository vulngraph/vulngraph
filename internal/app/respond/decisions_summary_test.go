package respond

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func newSummary() DecisionsSummary {
	return DecisionsSummary{ActionClasses: map[string]int{}, ConfidenceBands: map[string]int{},
		EscalationReasons: map[string]int{}, ConfidenceReasons: map[string]int{}}
}

// AddGroup derives every total from the one grouped scan, with the quick-win
// rule the safe_to_fix list filter applies.
func TestDecisionsSummaryAddGroup(t *testing.T) {
	tests := []struct {
		name  string
		group DecisionGroup
		want  func(*DecisionsSummary)
	}{
		{"escalated safe remediate is a quick win",
			DecisionGroup{Outcome: "escalated", Safe: true, ClassCount: ClassCount{ActionClass: "remediate", N: 3}},
			func(s *DecisionsSummary) { s.Total, s.Escalated, s.QuickWins = 3, 3, 3 }},
		{"parked safe isolate is a quick win",
			DecisionGroup{Outcome: "parked_for_approval", Safe: true, ClassCount: ClassCount{ActionClass: "isolate", N: 2}},
			func(s *DecisionsSummary) { s.Total, s.Parked, s.QuickWins = 2, 2, 2 }},
		{"an observe is never a quick win",
			DecisionGroup{Outcome: "observed", Safe: true, ClassCount: ClassCount{ActionClass: "observe", N: 4}},
			func(s *DecisionsSummary) { s.Total, s.Observed = 4, 4 }},
		{"a pattern a human denied is never a quick win",
			DecisionGroup{Outcome: "suppressed_by_verdict", Safe: true, ClassCount: ClassCount{ActionClass: "remediate", N: 5}},
			func(s *DecisionsSummary) { s.Total, s.SuppressedByVerdict = 5, 5 }},
		{"an unsafe band is no quick win",
			DecisionGroup{Outcome: "escalated", ClassCount: ClassCount{ActionClass: "remediate", N: 1}},
			func(s *DecisionsSummary) { s.Total, s.Escalated = 1, 1 }},
		{"an unknown outcome counts toward the total only",
			DecisionGroup{Outcome: "", ClassCount: ClassCount{N: 7}},
			func(s *DecisionsSummary) { s.Total = 7 }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := newSummary()
			got.AddGroup(tc.group)
			want := newSummary()
			want.Add(tc.group.ClassCount)
			tc.want(&want)
			require.Equal(t, want, got)
		})
	}
}

func summaryHotspots(t *testing.T, h *Handler) (int, []map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.DecisionsSummary(rec, httptest.NewRequest(http.MethodGet, "/api/decisions/summary", nil))
	if rec.Code != http.StatusOK {
		return rec.Code, nil
	}
	var got struct {
		Hotspots []map[string]any `json:"hotspots"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	return rec.Code, got.Hotspots
}

// The windowed audit-trail hotspot count is read on every summary, and a
// failed read fails the summary rather than rendering an empty panel as "no
// hotspots".
func TestDecisionsSummary_HotspotsAreReadEveryTime(t *testing.T) {
	trail := []EscalationHotspot{{TargetID: "trail", Count: 3, Latest: time.Unix(0, 0).UTC()}}

	reads := 0
	h := NewHandler(&fakeDecisionLister{hotspots: trail, hotspotReads: &reads}, fakeFindings{})
	code, got := summaryHotspots(t, h)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, 1, reads)
	require.Len(t, got, 1)
	require.Equal(t, "trail", got[0]["target_id"])

	code, _ = summaryHotspots(t, NewHandler(&failingHotspots{}, fakeFindings{}))
	require.Equal(t, http.StatusInternalServerError, code)
}

// failingHotspots serves a summary but fails the trail hotspot read.
type failingHotspots struct{ fakeDecisionLister }

func (*failingHotspots) EscalationHotspots(context.Context) ([]EscalationHotspot, error) {
	return nil, errors.New("ch down")
}
