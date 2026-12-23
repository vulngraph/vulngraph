package codefix

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/estatescope"
)

func get(t *testing.T, svc LinkReader, ctx context.Context) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/findings/f-1/code-fix", nil).WithContext(ctx)
	req.SetPathValue("id", findingID)
	rec := httptest.NewRecorder()
	NewHandler(svc).FindingLinks(rec, req)
	return rec
}

func TestFindingLinks_ShowsStateAndOutcome(t *testing.T) {
	w, id := linked(t)
	w.store.at(id).State, w.store.at(id).MergedAt, w.store.at(id).Outcome = PRMerged, mergedAt, OutcomeUnchanged
	rec := get(t, w.svc, context.Background())
	require.Equal(t, http.StatusOK, rec.Code)
	var out struct {
		Links []map[string]any `json:"links"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	require.Len(t, out.Links, 1)
	l := out.Links[0]
	assert.Equal(t, "acme-corp/infra", l["repo"])
	assert.EqualValues(t, 7, l["pr_number"])
	assert.Equal(t, "merged", l["state"])
	assert.Equal(t, "merged_unchanged", l["outcome"])
	assert.Equal(t, true, l["flagged"])
	assert.Equal(t, mergedAt.UTC().Format(time.RFC3339), l["merged_at"])
}

func TestFindingLinks_NoLinksIsAnEmptyList(t *testing.T) {
	rec := get(t, newWorld().svc, context.Background())
	require.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{"links":[]}`, rec.Body.String())
}

func TestFindingLinks_UnknownFindingIs404(t *testing.T) {
	w := newWorld()
	delete(w.findings.byID, findingID)
	rec := get(t, w.svc, context.Background())
	require.Equal(t, http.StatusNotFound, rec.Code)
	assert.Equal(t, "application/problem+json", rec.Header().Get("Content-Type"))
	assert.NotContains(t, rec.Body.String(), `"links"`)
}

func TestFindingLinks_AccountLimitedGets403(t *testing.T) {
	w, _ := linked(t)
	scope, _ := estatescope.New([]string{"111122223333"})
	rec := get(t, w.svc, estatescope.With(context.Background(), scope))
	require.Equal(t, http.StatusForbidden, rec.Code)
	assert.NotContains(t, rec.Body.String(), "acme-corp")
}

// The scope check runs before the finding lookup, so a scoped caller cannot
// tell an absent finding from one outside its accounts.
func TestFindingLinks_AccountLimitedUnknownFindingGets403(t *testing.T) {
	w := newWorld()
	delete(w.findings.byID, findingID)
	scope, _ := estatescope.New([]string{"111122223333"})
	rec := get(t, w.svc, estatescope.With(context.Background(), scope))
	require.Equal(t, http.StatusForbidden, rec.Code)
}

func TestFindingLinks_ShowNoEmailAndNoRawPollError(t *testing.T) {
	w, id := linked(t)
	l := w.store.at(id)
	l.LinkedBy = "o.wner@example.com"
	l.PollError = `pull request acme-corp/infra#7: get: GET https://ghe.internal.example/api/v3/repos/acme-corp/infra/pulls/7: 403 token abc`
	l.OutsideFiles, l.OutsideIncomplete = 2, true
	rec := get(t, w.svc, context.Background())
	require.Equal(t, http.StatusOK, rec.Code)
	assert.NotContains(t, rec.Body.String(), "example.com", "neither the address nor GitHub's wording leaves the server")
	assert.NotContains(t, rec.Body.String(), "token abc")
	var out struct {
		Links []map[string]any `json:"links"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	assert.Equal(t, "o.wner", out.Links[0]["linked_by"])
	assert.Equal(t, pollErrorShown, out.Links[0]["poll_error"])
	assert.Equal(t, true, out.Links[0]["outside_files_incomplete"])

	l.PollError = PollErrTrackingStopped
	var stopped struct {
		Links []map[string]any `json:"links"`
	}
	require.NoError(t, json.Unmarshal(get(t, w.svc, context.Background()).Body.Bytes(), &stopped))
	assert.Equal(t, PollErrTrackingStopped, stopped.Links[0]["poll_error"], "the one stored message that is generic is shown as it is")

	l.PollError, l.LinkedBy = "", "@example.com"
	var none struct {
		Links []map[string]any `json:"links"`
	}
	require.NoError(t, json.Unmarshal(get(t, w.svc, context.Background()).Body.Bytes(), &none))
	assert.Equal(t, "an admin", none.Links[0]["linked_by"])
	assert.NotContains(t, none.Links[0], "poll_error")
}

func TestFindingLinks_ARefusedMergeIsNotAFailedRefresh(t *testing.T) {
	w, id := linked(t)
	w.merge(7)
	pr := w.prs.prs[repoName+"#7"]
	pr.BaseRef = "release/1.0"
	w.prs.prs[repoName+"#7"] = pr
	_, err := w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	require.Contains(t, w.store.at(id).PollError, MergeRefusedPrefix)

	var out struct {
		Links []map[string]any `json:"links"`
	}
	require.NoError(t, json.Unmarshal(get(t, w.svc, context.Background()).Body.Bytes(), &out))
	assert.Equal(t, mergeRefusedShown, out.Links[0]["poll_error"])
	assert.NotContains(t, out.Links[0]["poll_error"], "release/1.0", "the detail stays out of the response")
	assert.NotEqual(t, pollErrorShown, out.Links[0]["poll_error"])
}
