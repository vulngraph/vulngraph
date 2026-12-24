package asset

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func postFindingCounts(t *testing.T, risk RiskProvider, body string) (int, findingCountsResponse) {
	t.Helper()
	rec := httptest.NewRecorder()
	NewHandler(NewService(newFakeRepo()), risk).
		FindingCounts(rec, httptest.NewRequest(http.MethodPost, "/api/assets/finding-counts", strings.NewReader(body)))
	var got findingCountsResponse
	if rec.Code == http.StatusOK {
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	}
	return rec.Code, got
}

// Every requested id is answered once; an id with no findings is 0 only
// because the rollup was read, and a failed or missing rollup is known=false
// with no counts at all.
func TestFindingCounts(t *testing.T) {
	scored := stubRisk{byID: map[string]AssetRisk{"a": {Count: 3, MaxScore: 72, Band: "high"}}}

	code, got := postFindingCounts(t, scored, `{"ids":["a","b","a",""]}`)
	require.Equal(t, http.StatusOK, code)
	require.True(t, got.Known)
	require.Equal(t, []assetFindingCount{
		{ID: "a", FindingCount: 3, MaxScore: 72, RiskBand: "high"},
		{ID: "b"},
	}, got.Counts)

	for name, risk := range map[string]RiskProvider{
		"rollup failed": stubRisk{err: errors.New("ch down")},
		"no provider":   nil,
	} {
		t.Run(name, func(t *testing.T) {
			code, got := postFindingCounts(t, risk, `{"ids":["a"]}`)
			require.Equal(t, http.StatusOK, code)
			require.False(t, got.Known)
			require.Empty(t, got.Counts, "an unread rollup is not zero findings")
		})
	}
}

func TestFindingCounts_RejectsBadInput(t *testing.T) {
	code, _ := postFindingCounts(t, stubRisk{}, `not json`)
	require.Equal(t, http.StatusBadRequest, code)

	ids := make([]string, maxFindingCountIDs+1)
	for i := range ids {
		ids[i] = "id-" + strconv.Itoa(i)
	}
	raw, err := json.Marshal(findingCountsRequest{IDs: ids})
	require.NoError(t, err)
	code, _ = postFindingCounts(t, stubRisk{}, string(raw))
	require.Equal(t, http.StatusBadRequest, code)
}
