package govern

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
)

type failingPending struct{}

func (failingPending) ListPending(context.Context, int, string) ([]reasoncache.Entry, error) {
	return nil, errors.New("clickhouse down")
}

// The summary counts the same queue Queue returns, and a failed read is a 500,
// never a zero count that reads as "nothing waiting".
func TestQueueSummary(t *testing.T) {
	pending := fakePending{entries: []reasoncache.Entry{
		{FindingID: "f1", ActionClass: "modify", Outcome: "parked_for_approval"},
		{FindingID: "f2", ActionClass: "isolate", Outcome: "escalated"},
	}}
	finds := fakeFindings{byID: map[string]finding.Finding{
		"f1": {ID: "f1", CheckID: "aws-privesc-16", ResourceID: "u1"},
		"f2": {ID: "f2", CheckID: "ssh-brute", ResourceID: "i-1"},
	}}
	h := NewHandler(svc(&fakeVerdicts{}, pending, finds, &fakeOutcomes{}, &fakeAudit{}))

	rec := httptest.NewRecorder()
	h.QueueSummary(rec, httptest.NewRequest(http.MethodGet, "/api/queue/summary", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var resp QueueSummaryResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.Equal(t, QueueSummaryResponse{Proposals: 2, Verdicts: 2}, resp)

	failing := NewHandler(svc(&fakeVerdicts{}, failingPending{}, finds, &fakeOutcomes{}, &fakeAudit{}))
	rec = httptest.NewRecorder()
	failing.QueueSummary(rec, httptest.NewRequest(http.MethodGet, "/api/queue/summary", nil))
	require.Equal(t, http.StatusInternalServerError, rec.Code)
}
