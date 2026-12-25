package costdata

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var end = time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)

// spendRows builds `days` daily rows ending at `end` for one connector and service.
func spendRows(connector, service string, days int, cost float64) []CostSnapshot {
	out := make([]CostSnapshot, days)
	for i := range out {
		out[i] = CostSnapshot{
			ConnectorID: connector, AccountID: "acct-" + connector, Service: service, CostUSD: cost,
			PeriodDate: end.AddDate(0, 0, -i), CollectedAt: end.Add(30 * time.Hour),
		}
	}
	return out
}

func TestSummarize_NoDataIsUnknownNotZero(t *testing.T) {
	got := summarize(nil, []CollectStatus{{ConnectorID: "c1", Outcome: OutcomePermissionDenied}}, 30)
	require.False(t, got.Collected)
	require.Empty(t, got.Daily)
	require.Len(t, got.Accounts, 1)
	require.False(t, got.Accounts[0].Priced, "an account with no rows is unpriced, not $0")

	resp := NewSpendResponse(got)
	require.Nil(t, resp.TotalUSD, "no stored spend: the total is absent, never 0")
	require.Equal(t, 1, resp.AccountsUnpriced)
	require.Nil(t, resp.Accounts[0].CostUSD)
	require.False(t, resp.Week.Known)
	require.Equal(t, KindActual, resp.Kind)
}

func TestSummarize_TotalsDailyServicesAndAccounts(t *testing.T) {
	var rows []CostSnapshot
	rows = append(rows, spendRows("c1", "Amazon S3", 30, 10)...)
	rows = append(rows, spendRows("c1", "EC2 - Other", 30, 2)...)
	rows = append(rows, spendRows("c2", "Amazon S3", 30, 1)...)
	statuses := []CollectStatus{
		{ConnectorID: "c1", AccountID: "acct-c1", Outcome: OutcomeOK},
		{ConnectorID: "c2", AccountID: "acct-c2", Outcome: OutcomeOK},
		{ConnectorID: "c3", Outcome: OutcomePermissionDenied},
	}
	got := summarize(rows, statuses, 30)

	require.True(t, got.Collected)
	require.Equal(t, end, got.WindowEnd)
	require.Equal(t, end.AddDate(0, 0, -29), got.WindowStart)
	require.InDelta(t, 30*13.0, got.TotalUSD, 1e-9)

	require.Len(t, got.Daily, 30)
	for _, d := range got.Daily {
		require.Equal(t, 2, d.Accounts)
		require.InDelta(t, 13.0, d.CostUSD, 1e-9)
	}

	require.Equal(t, "Amazon S3", got.Services[0].Service, "largest first")
	require.InDelta(t, 330.0, got.Services[0].CostUSD, 1e-9)
	require.InDelta(t, 77.0, got.Services[0].Last7USD, 1e-9)

	require.Len(t, got.Accounts, 3)
	require.Equal(t, "c1", got.Accounts[0].ConnectorID)
	require.True(t, got.Accounts[0].Priced)
	require.Equal(t, 30, got.Accounts[0].DaysReported)
	require.Equal(t, "c3", got.Accounts[2].ConnectorID, "unpriced accounts sort last")
	require.False(t, got.Accounts[2].Priced)

	require.True(t, got.Week.Known)
	require.Equal(t, end.AddDate(0, 0, -1), got.Week.Last7End, "the provisional newest day is left out")
	require.InDelta(t, 7*13.0, got.Week.Last7USD, 1e-9)
	require.InDelta(t, 7*13.0, got.Week.Prior7USD, 1e-9)

	resp := NewSpendResponse(got)
	require.Equal(t, 2, resp.AccountsPriced)
	require.Equal(t, 1, resp.AccountsUnpriced)
	require.Equal(t, "2026-12-24", resp.ProvisionalDate)
	require.NotNil(t, resp.TotalUSD)
}

func TestSummarize_DayWithoutDataHasNoAccounts(t *testing.T) {
	rows := spendRows("c1", "Amazon S3", 30, 5)
	rows = append(rows[:3], rows[4:]...) // drop end-3
	got := summarize(rows, nil, 30)
	missing := got.Daily[len(got.Daily)-4]
	require.Equal(t, end.AddDate(0, 0, -3), missing.Date)
	require.Equal(t, 0, missing.Accounts, "a day nobody reported is marked as no data")
	require.False(t, got.Week.Known, "a gap inside the two weeks is a coverage change")
	require.Contains(t, got.Week.Reason, "accounts reporting changed")
	require.Equal(t, 29, got.Accounts[0].DaysReported)
}

func TestSummarize_WeekUnknownWithFewDaysOrChangingCoverage(t *testing.T) {
	short := summarize(spendRows("c1", "S3", 10, 1), nil, 30)
	require.False(t, short.Week.Known)
	require.Contains(t, short.Week.Reason, "fewer than 14")

	// A second account starts reporting 5 days ago: more spend that is only
	// more coverage.
	rows := append(spendRows("c1", "S3", 30, 1), spendRows("c2", "S3", 5, 100)...)
	grew := summarize(rows, nil, 30)
	require.False(t, grew.Week.Known)
}

func TestSummaryHandler(t *testing.T) {
	repo := &fakeRepo{recent: spendRows("c1", "Amazon S3", 30, 1)}
	rec := httptest.NewRecorder()
	NewHandler(NewService(repo)).Summary(rec, httptest.NewRequest(http.MethodGet, "/api/cost/summary", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), `"kind":"actual"`)
	require.Contains(t, rec.Body.String(), `"total_usd":30`)

	repo.recentErr = errors.New("pg down")
	rec = httptest.NewRecorder()
	NewHandler(NewService(repo)).Summary(rec, httptest.NewRequest(http.MethodGet, "/api/cost/summary", nil))
	require.Equal(t, http.StatusInternalServerError, rec.Code, "a failed read is an error, never an empty summary")
}

func TestSpend_StatusReadFailureIsAnError(t *testing.T) {
	_, err := NewService(&failingStatusRepo{fakeRepo: &fakeRepo{}}).Spend(context.Background())
	require.Error(t, err)
}

type failingStatusRepo struct{ *fakeRepo }

func (failingStatusRepo) ListStatuses(context.Context) ([]CollectStatus, error) {
	return nil, errors.New("pg down")
}
