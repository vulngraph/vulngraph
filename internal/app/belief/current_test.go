package belief

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

type fakeFindings struct {
	f   finding.Finding
	err error
}

func (f fakeFindings) Get(context.Context, string) (finding.Finding, error) { return f.f, f.err }

func confirmedBelief() Belief {
	return Belief{
		FindingID: "f1", ResourceID: "role-1", Claim: "elevated", Severity: finding.Severity("high"),
		Confidence: ConfidenceHigh, Status: StatusConfirmed, Provenance: ProvenanceDeterministic,
		Evidence: []Evidence{{Clause: "active privilege-escalation path", Source: "must_fix", Fact: "path"}},
	}
}

// A belief formed while a finding was open is not rewritten when it resolves:
// the read says the finding is resolved and the belief superseded, so "active
// path" is never shown as a current claim. A finding that cannot be read is
// unknown, never open.
func TestCurrent_SaysWhetherTheFindingIsStillOpen(t *testing.T) {
	resolvedAt := time.Date(2026, 12, 25, 21, 32, 58, 0, time.UTC)
	for name, tc := range map[string]struct {
		findings   Findings
		state      string
		superseded bool
	}{
		"open":       {fakeFindings{f: finding.Finding{ID: "f1"}}, FindingOpen, false},
		"resolved":   {fakeFindings{f: finding.Finding{ID: "f1", ResolvedAt: resolvedAt, ResolutionReason: finding.ReasonFixed}}, FindingResolved, true},
		"not stored": {fakeFindings{err: fmt.Errorf("Get: %w", finding.ErrNotFound)}, FindingStateUnknown, false},
		"read fails": {fakeFindings{err: errors.New("clickhouse down")}, FindingStateUnknown, false},
		"no reader":  {nil, FindingStateUnknown, false},
	} {
		t.Run(name, func(t *testing.T) {
			store := &memStore{saved: []Belief{confirmedBelief()}}
			svc := NewService(store)
			if tc.findings != nil {
				svc = svc.WithFindings(tc.findings)
			}
			c, err := svc.Current(context.Background(), "f1")
			require.NoError(t, err)
			require.Equal(t, tc.state, c.FindingState)
			require.Equal(t, tc.superseded, c.Superseded())

			resp := NewResponse(c)
			require.Equal(t, tc.state, resp.FindingState)
			require.Equal(t, tc.superseded, resp.Superseded)
			require.Equal(t, StatusConfirmed, resp.Status)
			if tc.superseded {
				require.NotNil(t, resp.FindingResolvedAt)
				require.True(t, resp.FindingResolvedAt.Equal(resolvedAt))
				require.Equal(t, "fixed", resp.ResolutionReason)
			} else {
				require.Nil(t, resp.FindingResolvedAt)
			}
		})
	}
}

func TestHandlerGet_ResolvedFindingReadsSuperseded(t *testing.T) {
	store := &memStore{saved: []Belief{confirmedBelief()}}
	svc := NewService(store).WithFindings(fakeFindings{f: finding.Finding{ID: "f1", ResolvedAt: time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)}})
	req := httptest.NewRequest(http.MethodGet, "/api/beliefs/f1", nil)
	req.SetPathValue("finding_id", "f1")
	rec := httptest.NewRecorder()
	NewHandler(svc).Get(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	var got map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, "resolved", got["finding_state"])
	require.Equal(t, true, got["superseded"])

	missing := httptest.NewRequest(http.MethodGet, "/api/beliefs/nope", nil)
	missing.SetPathValue("finding_id", "nope")
	rec = httptest.NewRecorder()
	NewHandler(NewService(&memStore{})).Get(rec, missing)
	require.Equal(t, http.StatusNotFound, rec.Code)
}
