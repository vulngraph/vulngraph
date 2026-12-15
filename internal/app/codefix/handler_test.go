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

func TestFindingLinks_AccountLimitedGets403(t *testing.T) {
	w, _ := linked(t)
	scope, _ := estatescope.New([]string{"111122223333"})
	rec := get(t, w.svc, estatescope.With(context.Background(), scope))
	require.Equal(t, http.StatusForbidden, rec.Code)
	assert.NotContains(t, rec.Body.String(), "acme-corp")
}
