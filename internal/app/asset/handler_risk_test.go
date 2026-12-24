package asset

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

type stubRisk struct {
	byID map[string]AssetRisk
	err  error
}

func (s stubRisk) RiskByResource(context.Context, []string) (map[string]AssetRisk, error) {
	return s.byID, s.err
}

func (s stubRisk) RiskiestResources(context.Context, int) ([]RankedRisk, error) { return nil, s.err }

// An asset's risk on the wire is its finding rollup. The stored RiskScore is
// the graph's severity floor (0 below high), served as graph_base_score, never
// as a risk_score beside a real max_score; a failed rollup is risk_known=false.
func TestGet_RiskIsTheFindingRollup(t *testing.T) {
	fr := newFakeRepo()
	// An internet-facing instance whose worst finding is medium: floor 0, risk 50.
	fr.assets["i-1"] = Asset{ID: "i-1", Type: "ec2_instance", RiskScore: 0}
	scored := map[string]AssetRisk{"i-1": {Count: 3, MaxScore: 50, Band: "medium"}}

	for _, tc := range []struct {
		name      string
		risk      RiskProvider
		wantKnown bool
		wantMax   float64
		wantCount float64
	}{
		{"rollup read", stubRisk{byID: scored}, true, 50, 3},
		{"no findings", stubRisk{byID: map[string]AssetRisk{}}, true, 0, 0},
		{"rollup failed", stubRisk{err: errors.New("ch down")}, false, 0, 0},
		{"no provider", nil, false, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/assets/i-1", nil)
			req.SetPathValue("id", "i-1")
			rec := httptest.NewRecorder()
			NewHandler(NewService(fr), tc.risk).Get(rec, req)
			require.Equal(t, http.StatusOK, rec.Code)
			var got map[string]any
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
			require.NotContains(t, got, "risk_score", "a severity floor must not read as the asset's risk")
			require.EqualValues(t, 0, got["graph_base_score"])
			require.Equal(t, tc.wantKnown, got["risk_known"], "never omitted: false is the load-bearing value")
			require.EqualValues(t, tc.wantMax, got["max_score"])
			require.EqualValues(t, tc.wantCount, got["finding_count"])
		})
	}
}

// rankedRisk serves a worst-first ranking for the min_risk filter.
type rankedRisk struct {
	stubRisk
	ranked []RankedRisk
	limit  int
}

func (r *rankedRisk) RiskiestResources(_ context.Context, limit int) ([]RankedRisk, error) {
	r.limit = limit
	if r.err != nil {
		return nil, r.err
	}
	return r.ranked[:min(limit, len(r.ranked))], nil
}

func listIDs(t *testing.T, h *Handler, query string) (int, []string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.List(rec, httptest.NewRequest(http.MethodGet, "/api/assets?"+query, nil))
	if rec.Code != http.StatusOK {
		return rec.Code, nil
	}
	var page struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &page))
	ids := []string{}
	for _, it := range page.Items {
		ids = append(ids, it.ID)
	}
	return rec.Code, ids
}

// min_risk filters on the risk the Risk column shows (the finding rollup's
// max_score), not on graph_base_score: an asset with base score 80 whose
// findings score 30 is not ">= 85", and one with base score 0 whose medium
// finding scores 88 is.
func TestList_MinRiskFiltersTheShownRisk(t *testing.T) {
	fr := newFakeRepo()
	fr.assets["floor-high"] = Asset{ID: "floor-high", Type: "ec2_instance", RiskScore: 80}
	fr.assets["scored-high"] = Asset{ID: "scored-high", Type: "load_balancer", RiskScore: 0}
	fr.assets["scored-mid"] = Asset{ID: "scored-mid", Type: "load_balancer", RiskScore: 0}
	risk := &rankedRisk{ranked: []RankedRisk{
		{ResourceID: "scored-high", AssetRisk: AssetRisk{Count: 1, MaxScore: 88}},
		{ResourceID: "scored-mid", AssetRisk: AssetRisk{Count: 2, MaxScore: 60}},
		{ResourceID: "floor-high", AssetRisk: AssetRisk{Count: 1, MaxScore: 30}},
	}}
	h := NewHandler(NewService(fr), risk)

	code, ids := listIDs(t, h, "min_risk=85")
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, []string{"scored-high"}, ids)

	_, ids = listIDs(t, h, "min_risk=50")
	require.ElementsMatch(t, []string{"scored-high", "scored-mid"}, ids)

	_, ids = listIDs(t, h, "min_risk=95")
	require.Empty(t, ids, "nothing scores 95: an empty page, not the whole inventory")

	code, _ = listIDs(t, h, "min_risk=101")
	require.Equal(t, http.StatusBadRequest, code)
	code, _ = listIDs(t, h, "sort=risk&min_risk=50")
	require.Equal(t, http.StatusBadRequest, code, "the risk view ranks the whole estate")

	code, _ = listIDs(t, NewHandler(NewService(fr), &rankedRisk{stubRisk: stubRisk{err: errors.New("ch down")}}), "min_risk=50")
	require.Equal(t, http.StatusInternalServerError, code, "an unread rollup is an error, never an unfiltered page")
	code, _ = listIDs(t, NewHandler(NewService(fr), nil), "min_risk=50")
	require.Equal(t, http.StatusServiceUnavailable, code)
}

// More resources at the floor than the filter binds is a 422, never a page
// silently cut to the first minRiskIDLimit.
func TestList_MinRiskOverTheBoundIsRefused(t *testing.T) {
	risk := &rankedRisk{}
	for i := 0; i <= minRiskIDLimit; i++ {
		risk.ranked = append(risk.ranked, RankedRisk{ResourceID: strconv.Itoa(i), AssetRisk: AssetRisk{MaxScore: 90}})
	}
	code, _ := listIDs(t, NewHandler(NewService(newFakeRepo()), risk), "min_risk=50")
	require.Equal(t, http.StatusUnprocessableEntity, code)
	require.Equal(t, minRiskIDLimit+1, risk.limit)
}

// min_risk (the finding risk the list shows) and min_score (the base score)
// are different scores; asking for both is refused, not read as one.
func TestList_MinRiskWithMinScoreIsRefused(t *testing.T) {
	code, _ := listIDs(t, NewHandler(NewService(newFakeRepo()), &rankedRisk{}), "min_risk=50&min_score=50")
	require.Equal(t, http.StatusBadRequest, code)
}
