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

// spendRows builds `days` daily rows ending at `last` for one connector,
// account and service.
func spendRows(connector, account, service string, last time.Time, days int, cost float64) []CostSnapshot {
	out := make([]CostSnapshot, days)
	for i := range out {
		out[i] = CostSnapshot{
			ConnectorID: connector, AccountID: account, Service: service, CostUSD: cost,
			PeriodDate: last.AddDate(0, 0, -i), CollectedAt: end.Add(30 * time.Hour),
		}
	}
	return out
}

func TestSummarize_NoDataIsUnknownNotZero(t *testing.T) {
	got := summarize(nil,
		[]ConnectorRef{{ID: "c1", Name: "prod"}, {ID: "c2", Name: "never-attempted"}},
		[]CollectStatus{{ConnectorID: "c1", Outcome: OutcomePermissionDenied}}, 30)
	require.False(t, got.Collected)
	require.Empty(t, got.Daily)
	require.Len(t, got.Connectors, 2, "an enabled connector never attempted is still counted")
	for _, c := range got.Connectors {
		require.False(t, c.Priced, "a connector with no rows is unpriced, not $0")
	}

	resp := NewSpendResponse(got)
	require.Nil(t, resp.TotalUSD, "no stored spend: the total is absent, never 0")
	require.Equal(t, 2, resp.ConnectorsTotal)
	require.Equal(t, 2, resp.ConnectorsUnpriced)
	require.Equal(t, 0, resp.AccountsBilled)
	require.False(t, resp.Week.Known)
	require.Equal(t, KindActual, resp.Kind)
	require.Equal(t, CostBasis, resp.Basis)
}

// An organization's management connector stores every member's spend, and
// the member's own connector stores it too: it must count once.
func TestSummarize_AnAccountReadByTwoConnectorsCountsOnce(t *testing.T) {
	var rows []CostSnapshot
	rows = append(rows, spendRows("mgmt", "111", "Amazon S3", end, 30, 10)...)
	rows = append(rows, spendRows("mgmt", "222", "Amazon S3", end, 30, 4)...)
	rows = append(rows, spendRows("member", "222", "Amazon S3", end, 30, 4)...)
	connectors := []ConnectorRef{{ID: "mgmt", Name: "org"}, {ID: "member", Name: "member"}, {ID: "idle", Name: "denied"}}
	statuses := []CollectStatus{{ConnectorID: "idle", Outcome: OutcomePermissionDenied}}

	got := summarize(rows, connectors, statuses, 30)
	require.InDelta(t, 30*14.0, got.TotalUSD, 1e-9, "account 222 is counted once, not twice")
	require.Len(t, got.Accounts, 2)
	require.Equal(t, "111", got.Accounts[0].AccountID)
	require.True(t, got.Accounts[0].AccountKnown)
	require.Equal(t, []string{"member", "mgmt"}, got.Accounts[1].Connectors, "both connectors that read 222 are named")
	for _, d := range got.Daily {
		require.Equal(t, 2, d.Accounts)
	}

	resp := NewSpendResponse(got)
	require.Equal(t, 2, resp.AccountsBilled)
	require.Equal(t, 3, resp.ConnectorsTotal)
	require.Equal(t, 2, resp.ConnectorsReporting)
	require.Equal(t, 1, resp.ConnectorsUnpriced)
	require.Equal(t, "idle", resp.Connectors[2].ConnectorID, "unpriced connectors sort last")
	require.Equal(t, 2, resp.Connectors[0].Accounts)
}

// The headline read "9 of 9 connectors reporting" while one connector's
// latest collection fetched spend and failed to store it. A connector reports
// only when its latest collection succeeded; a failed one holding older spend
// is stale.
func TestSpendResponse_ReportingFollowsTheLatestCollection(t *testing.T) {
	var rows []CostSnapshot
	for _, id := range []string{"ok", "empty", "unrecorded", "store", "api", "late"} {
		rows = append(rows, spendRows(id, "acct-"+id, "Amazon S3", end, 3, 1)...)
	}
	connectors := []ConnectorRef{{ID: "ok"}, {ID: "empty"}, {ID: "unrecorded"}, {ID: "store"}, {ID: "api"}, {ID: "late"}, {ID: "none"}}
	statuses := []CollectStatus{
		{ConnectorID: "ok", Outcome: OutcomeOK},
		{ConnectorID: "empty", Outcome: OutcomeEmpty},
		{ConnectorID: "store", Outcome: OutcomeStoreError},
		{ConnectorID: "api", Outcome: OutcomeAPIError},
		{ConnectorID: "late", Outcome: OutcomeNotAttempted},
		{ConnectorID: "none", Outcome: OutcomePermissionDenied},
	}
	resp := NewSpendResponse(summarize(rows, connectors, statuses, 30))
	require.Equal(t, 7, resp.ConnectorsTotal)
	require.Equal(t, 3, resp.ConnectorsReporting, "ok, empty and a connector with no recorded attempt")
	require.Equal(t, 3, resp.ConnectorsStale, "store_error, api_error and not_attempted hold spend from an older run")
	require.Equal(t, 1, resp.ConnectorsUnpriced)
}

func TestSpendResponse_TotalsComplete(t *testing.T) {
	for _, tc := range []struct {
		name     string
		summary  SpendSummary
		complete bool
		reason   string
	}{
		{"not collected", SpendSummary{}, false, "no spend is stored"},
		{"complete", SpendSummary{Collected: true}, true, ""},
		{"unpriced", SpendSummary{Collected: true, Connectors: []ConnectorCoverage{{}}}, false, "some connectors have no stored spend"},
		{"stale", SpendSummary{Collected: true, Connectors: []ConnectorCoverage{{Priced: true, Outcome: OutcomeAPIError}}}, false, "some connectors have stale spend"},
		{"both", SpendSummary{Collected: true, Connectors: []ConnectorCoverage{{}, {Priced: true, Outcome: OutcomeAPIError}}}, false, "some connectors have no stored spend; some connectors have stale spend"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := NewSpendResponse(tc.summary)
			require.Equal(t, tc.complete, got.TotalsComplete)
			require.Equal(t, tc.reason, got.PartialReason)
		})
	}
}

func TestSummarize_TotalsServicesAndWeek(t *testing.T) {
	var rows []CostSnapshot
	rows = append(rows, spendRows("c1", "111", "Amazon S3", end, 30, 10)...)
	rows = append(rows, spendRows("c1", "111", "AWS Support", end, 30, 2)...)
	got := summarize(rows, []ConnectorRef{{ID: "c1"}}, nil, 30)

	require.True(t, got.Collected)
	require.Equal(t, end, got.WindowEnd)
	require.Equal(t, end.AddDate(0, 0, -29), got.WindowStart)
	require.InDelta(t, 30*12.0, got.TotalUSD, 1e-9)
	require.Equal(t, "Amazon S3", got.Services[0].Service, "largest first")
	require.InDelta(t, 70.0, got.Services[0].Last7USD, 1e-9)

	require.True(t, got.Daily[29].Provisional, "the connector's newest day is provisional")
	require.False(t, got.Daily[28].Provisional)
	require.True(t, got.Week.Known)
	require.Equal(t, end.AddDate(0, 0, -1), got.Week.Last7End, "the provisional newest day is left out")
	require.InDelta(t, 7*12.0, got.Week.Last7USD, 1e-9)
	require.InDelta(t, 7*12.0, got.Week.Prior7USD, 1e-9)
}

// A connector whose newest day is older than the others' makes its newest day
// provisional, and the weeks end before it.
func TestSummarize_EachConnectorsNewestDayIsProvisional(t *testing.T) {
	var rows []CostSnapshot
	rows = append(rows, spendRows("c1", "111", "S3", end, 30, 1)...)
	rows = append(rows, spendRows("c2", "222", "S3", end.AddDate(0, 0, -2), 28, 1)...)
	got := summarize(rows, []ConnectorRef{{ID: "c1"}, {ID: "c2"}}, nil, 30)
	require.True(t, got.Daily[27].Provisional, "c2's newest day")
	require.True(t, got.Daily[29].Provisional, "c1's newest day")
	require.Equal(t, end.AddDate(0, 0, -3), got.Week.Last7End)
	require.True(t, got.Week.Known)
}

func TestSummarize_WeekComparesAccountSetsNotCounts(t *testing.T) {
	// Account 111 stops and 333 starts on the same day: the count stays 2,
	// the set changes, and the comparison is withheld.
	var rows []CostSnapshot
	rows = append(rows, spendRows("c1", "222", "S3", end, 30, 1)...)
	rows = append(rows, spendRows("c1", "111", "S3", end.AddDate(0, 0, -5), 25, 1)...)
	rows = append(rows, spendRows("c1", "333", "S3", end, 5, 50)...)
	got := summarize(rows, []ConnectorRef{{ID: "c1"}}, nil, 30)
	require.False(t, got.Week.Known)
	require.Contains(t, got.Week.Reason, "accounts reporting changed")
}

func TestSummarize_DayWithoutDataHasNoAccounts(t *testing.T) {
	rows := spendRows("c1", "111", "Amazon S3", end, 30, 5)
	rows = append(rows[:3], rows[4:]...) // drop end-3
	got := summarize(rows, []ConnectorRef{{ID: "c1"}}, nil, 30)
	missing := got.Daily[len(got.Daily)-4]
	require.Equal(t, end.AddDate(0, 0, -3), missing.Date)
	require.Equal(t, 0, missing.Accounts, "a day nobody reported is marked as no data")
	require.False(t, got.Week.Known, "a gap inside the two weeks is a coverage change")
	require.Equal(t, 29, got.Accounts[0].DaysReported)
}

func TestSummarize_WeekUnknownWithFewDays(t *testing.T) {
	short := summarize(spendRows("c1", "111", "S3", end, 10, 1), []ConnectorRef{{ID: "c1"}}, nil, 30)
	require.False(t, short.Week.Known)
	require.Contains(t, short.Week.Reason, "fewer than 14")
}

func TestSummarize_RowWithoutAccountStandsForItsConnector(t *testing.T) {
	rows := spendRows("c1", "", "S3", end, 3, 1)
	got := summarize(rows, []ConnectorRef{{ID: "c1"}}, nil, 30)
	require.Len(t, got.Accounts, 1)
	require.False(t, got.Accounts[0].AccountKnown)
	require.Equal(t, "c1", got.Accounts[0].AccountID)
}

func TestSummaryHandler(t *testing.T) {
	repo := &fakeRepo{recent: spendRows("c1", "111", "Amazon S3", end, 30, 1), connectors: []ConnectorRef{{ID: "c1"}}}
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

func TestSpend_ReadFailuresAreErrors(t *testing.T) {
	_, err := NewService(&failingStatusRepo{fakeRepo: &fakeRepo{}}).Spend(context.Background())
	require.Error(t, err)
	_, err = NewService(&fakeRepo{connectorsErr: errors.New("pg down")}).Spend(context.Background())
	require.Error(t, err)
}

type failingStatusRepo struct{ *fakeRepo }

func (failingStatusRepo) ListStatuses(context.Context) ([]CollectStatus, error) {
	return nil, errors.New("pg down")
}

// A connector holding many accounts folds them into one series per service
// before the anomaly rule reads it.
func TestSumAccounts(t *testing.T) {
	rows := spendRows("c1", "111", "S3", end, 2, 1)
	rows = append(rows, spendRows("c1", "222", "S3", end, 2, 2)...)
	got := sumAccounts(rows)
	require.Len(t, got, 2)
	for _, r := range got {
		require.InDelta(t, 3.0, r.CostUSD, 1e-9)
	}
}
