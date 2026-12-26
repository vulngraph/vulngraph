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
	return postFindingCountsRepo(t, newFakeRepo(), risk, body)
}

func postFindingCountsRepo(t *testing.T, repo *fakeRepo, risk RiskProvider, body string) (int, findingCountsResponse) {
	t.Helper()
	rec := httptest.NewRecorder()
	NewHandler(NewService(repo), risk).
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
		{ID: "a", FindingCount: 3, MaxScore: 72, RiskBand: "high", RiskKnown: true},
		{ID: "b", RiskKnown: true},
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

// The graph table showed "Findings 0" for a container image that ships 976
// package findings: its own rollup counts none of them. An image's count, and
// one whose findings are all unscored, is unknown with the reason, never 0; an
// unread type leaves every count unknown.
func TestFindingCounts_UnmeasuredRiskIsUnknown(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["img"] = Asset{ID: "img", Type: "container_image"}
	repo.assets["host"] = Asset{ID: "host", Type: "ec2_instance"}
	repo.assets["unscored"] = Asset{ID: "unscored", Type: "ec2_instance"}
	risk := stubRisk{byID: map[string]AssetRisk{
		"host":     {Count: 2, MaxScore: 40, Band: "medium"},
		"unscored": {Count: 1, Unscored: 1},
	}}

	code, got := postFindingCountsRepo(t, repo, risk, `{"ids":["img","host","unscored"]}`)
	require.Equal(t, http.StatusOK, code)
	require.True(t, got.Known)
	require.Equal(t, []assetFindingCount{
		{ID: "img", RiskUnknownReason: PackageRiskReason},
		{ID: "host", FindingCount: 2, MaxScore: 40, RiskBand: "medium", RiskKnown: true},
		{ID: "unscored", RiskUnknownReason: UnscoredRiskReason},
	}, got.Counts)

	repo.byIDsErr = errors.New("ch down")
	code, got = postFindingCountsRepo(t, repo, risk, `{"ids":["img","host"]}`)
	require.Equal(t, http.StatusOK, code)
	require.False(t, got.Known, "without the types no count can be trusted")
	require.Empty(t, got.Counts)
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
