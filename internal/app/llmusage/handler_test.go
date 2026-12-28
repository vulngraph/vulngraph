package llmusage

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHandlerSummary(t *testing.T) {
	repo := &fakeRepo{lines: []Line{
		{Purpose: PurposeChat, Model: "m", Interactive: true, Calls: 3, InputTokens: 10, CostMicroUSD: 1_500_000},
		{Purpose: PurposeReason, Model: "m", Calls: 2, UnreportedCalls: 1, CostMicroUSD: 2_500_000},
	}}
	h := NewHandler(newSvc(repo, Budget{MonthlyMicroUSD: 50_000_000}))
	rec := httptest.NewRecorder()
	h.Summary(rec, httptest.NewRequest(http.MethodGet, "/api/llm/usage?month=2026-09", nil))
	require.Equal(t, http.StatusOK, rec.Code)

	var got SummaryResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, "2026-09", got.Month)
	require.InDelta(t, 50.0, got.MonthlyBudgetUSD, 1e-9)
	require.InDelta(t, 0.0, got.InteractiveBudgetUSD, 1e-9)
	require.InDelta(t, 4.0, got.SpentUSD, 1e-9)
	require.InDelta(t, 1.5, got.InteractiveSpentUSD, 1e-9)
	require.InDelta(t, 2.5, got.BackgroundSpentUSD, 1e-9)
	require.Len(t, got.Lines, 2)
	require.Equal(t, "chat", got.Lines[0].Purpose)
	require.EqualValues(t, 1, got.Lines[1].UnreportedCalls)
	require.NotNil(t, got.DefaultPriceUsedForModels)
	require.True(t, got.PriceSourceKnown)
	require.Empty(t, got.PriceSourceNote)
}

func TestHandlerSummary_UnrecordedIsNotGloballyKnown(t *testing.T) {
	h := NewHandler(newSvc(&fakeRepo{}, Budget{}))
	rec := httptest.NewRecorder()
	h.Summary(rec, httptest.NewRequest(http.MethodGet, "/api/llm/usage", nil))
	var got map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Contains(t, got, "unrecorded_known")
	require.Equal(t, false, got["unrecorded_known"])
}

// Calls recorded before the price source was stored make the default-price
// list partial, and the response says so instead of an unqualified [].
func TestHandlerSummary_PriceSourceUnknownForEarlierCalls(t *testing.T) {
	repo := &fakeRepo{lines: []Line{
		{Purpose: PurposeReason, Model: "m", Calls: 4, CostMicroUSD: 3_000_000, PriceSourceUnknownCalls: 4, PriceSourceUnknownMicroUSD: 3_000_000},
	}}
	h := NewHandler(newSvc(repo, Budget{}))
	rec := httptest.NewRecorder()
	h.Summary(rec, httptest.NewRequest(http.MethodGet, "/api/llm/usage", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var got SummaryResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.False(t, got.PriceSourceKnown)
	require.Contains(t, got.PriceSourceNote, "unknown for earlier calls")
	require.Equal(t, []string{"m"}, got.PriceSourceUnknownForModels)
	require.EqualValues(t, 4, got.PriceSourceUnknownCalls)
	require.InDelta(t, 3.0, got.PriceSourceUnknownUSD, 1e-9)
	require.EqualValues(t, 4, got.Lines[0].PriceSourceUnknownCalls)
}

func TestHandlerSummary_BadMonthIs400(t *testing.T) {
	h := NewHandler(newSvc(&fakeRepo{}, Budget{}))
	rec := httptest.NewRecorder()
	h.Summary(rec, httptest.NewRequest(http.MethodGet, "/api/llm/usage?month=13-2026", nil))
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Equal(t, "application/problem+json", rec.Header().Get("Content-Type"))
}

// GET /api/llm/usage states whether a monthly budget is set, as get_llm_usage
// does: monthly_budget_usd 0 is unlimited, never nothing left.
func TestNewSummaryResponse_StatesWhetherABudgetIsSet(t *testing.T) {
	require.False(t, NewSummaryResponse(Summary{}).MonthlyBudgetConfigured)
	require.True(t, NewSummaryResponse(Summary{Budget: Budget{MonthlyMicroUSD: 1}}).MonthlyBudgetConfigured)
}
