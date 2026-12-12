package savedquery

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

// historyRepo is fakeRepo whose List reports each query's newest recorded run
// as LastAttempt, as PGRepo's lateral join does.
type historyRepo struct {
	fakeRepo
	query SavedQuery
}

func (h *historyRepo) List(context.Context) ([]SavedQuery, error) {
	q := h.query
	if n := len(h.recorded); n > 0 {
		last := h.recorded[n-1].run
		last.RanAt = time.Date(2026, 10, 20, 0, 0, n, 0, time.UTC)
		q.LastAttempt = &last
	}
	return []SavedQuery{q}, nil
}

func listResponse(t *testing.T, svc *Service) queryResponse {
	t.Helper()
	rec := httptest.NewRecorder()
	NewHandler(svc).List(rec, httptest.NewRequest(http.MethodGet, "/api/saved-queries", nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var body struct {
		Queries []queryResponse `json:"queries"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Len(t, body.Queries, 1)
	return body.Queries[0]
}

// The response carries the newest run of any outcome beside the baseline: a
// scheduled query whose runs fail or truncate keeps its old baseline, and
// must not read as healthy; a manual-only query that ran is not "never run".
func TestList_ReportsLatestAttemptBesideTheBaseline(t *testing.T) {
	baselineAt := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	q := SavedQuery{ID: "q1", Name: "n", Cypher: "MATCH (n) RETURN n", Schedule: "0 * * * *",
		LastRunAt: &baselineAt, LastResultCount: 12, LastResultHash: "h"}
	repo := &historyRepo{query: q}
	runner := &fakeRunner{}
	svc := NewService(repo).WithRunner(runner).WithReadiness(ready)

	resp := listResponse(t, svc)
	require.Empty(t, resp.LastAttemptAt, "never run")
	require.Empty(t, resp.LastAttemptStatus)

	runner.err = errors.New("graph engine timeout")
	_, err := svc.Run(context.Background(), q, TriggerSchedule)
	require.Error(t, err)
	resp = listResponse(t, svc)
	require.Equal(t, RunStatusFailed, resp.LastAttemptStatus)
	require.Contains(t, resp.LastAttemptError, "graph engine timeout")
	require.Equal(t, TriggerSchedule, resp.LastAttemptTrigger)
	require.NotEmpty(t, resp.LastAttemptAt)
	require.Equal(t, "2026-10-01T00:00:00Z", resp.LastRunAt, "the baseline stays where the last good run left it")
	require.Equal(t, 12, resp.LastResultCount)

	runner.err, runner.res = nil, QueryResult{NodeIDs: []string{"a"}, Truncated: true}
	_, err = svc.Run(context.Background(), q, TriggerSchedule)
	require.ErrorIs(t, err, ErrResultTruncated)
	resp = listResponse(t, svc)
	require.Equal(t, RunStatusTruncated, resp.LastAttemptStatus)
	require.Equal(t, ErrResultTruncated.Error(), resp.LastAttemptError)

	runner.res = QueryResult{NodeIDs: []string{"a"}}
	_, err = svc.Run(context.Background(), q, TriggerManual)
	require.NoError(t, err)
	resp = listResponse(t, svc)
	require.Equal(t, RunStatusOK, resp.LastAttemptStatus)
	require.Empty(t, resp.LastAttemptError)
	require.Equal(t, TriggerManual, resp.LastAttemptTrigger)
}

func TestRunStatus(t *testing.T) {
	tests := []struct {
		err  string
		want string
	}{
		{"", RunStatusOK},
		{ErrResultTruncated.Error(), RunStatusTruncated},
		{"change alert not delivered, baseline kept: smtp down", RunStatusFailed},
		{"change alert reached no channel, baseline advanced: none", RunStatusFailed},
		{"cypher syntax error", RunStatusFailed},
		{legacyMultiHopIncomplete, RunStatusOK},
		{"savedquery: multi-hop results may be incomplete", RunStatusFailed},
	}
	for _, tt := range tests {
		require.Equal(t, tt.want, Run{Error: tt.err}.Status(), tt.err)
	}
}

// A run the former engine recorded with its multi-hop warning returned its
// rows: it reads as ok, with no error beside it, not as a failure.
// The legacy error is what stored runs hold; renaming it reads them as failed.
func TestLegacyMultiHopIncompleteMatchesStoredRuns(t *testing.T) {
	stored := "savedquery: multi-hop results may be incomplete — a graph node table is above one engine node group (ladybug#1341)"
	require.Equal(t, stored, legacyMultiHopIncomplete)
	require.Equal(t, RunStatusOK, Run{Error: stored}.Status())
}

func TestToResponse_LegacyIncompleteRunIsOK(t *testing.T) {
	ranAt := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	resp := toResponse(SavedQuery{ID: "q1", LastAttempt: &Run{RanAt: ranAt, Trigger: TriggerSchedule, Error: legacyMultiHopIncomplete}})
	require.Equal(t, RunStatusOK, resp.LastAttemptStatus)
	require.Empty(t, resp.LastAttemptError)
}

// A manual run while the graph is loading ran nothing. It is a 503 the caller
// can retry, not a 500, and no run is recorded.
func TestRun_GraphNotReadyIs503(t *testing.T) {
	repo := &fakeRepo{}
	svc := NewService(repo).WithRunner(&fakeRunner{}).WithReadiness(func() bool { return false })
	req := httptest.NewRequest(http.MethodPost, "/api/saved-queries/q1/run", nil)
	req.SetPathValue("id", "q1")
	rec := httptest.NewRecorder()
	NewHandler(svc).Run(rec, req)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	require.Empty(t, repo.recorded)
}

// A history row carries its outcome, and a legacy incomplete-warning run is
// ok with no error beside it, as the query's last attempt is.
func TestToRunResponse_StatusAndErrorAgree(t *testing.T) {
	ranAt := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		err, status, wantErr string
	}{
		{"", RunStatusOK, ""},
		{legacyMultiHopIncomplete, RunStatusOK, ""},
		{ErrResultTruncated.Error(), RunStatusTruncated, ErrResultTruncated.Error()},
		{"cypher syntax error", RunStatusFailed, "cypher syntax error"},
	} {
		resp := toRunResponse(Run{RanAt: ranAt, Trigger: TriggerSchedule, Error: tt.err})
		require.Equal(t, tt.status, resp.Status, tt.err)
		require.Equal(t, tt.wantErr, resp.Error, tt.err)
		require.Equal(t, "2026-10-01T00:00:00Z", resp.RanAt)
	}
}
