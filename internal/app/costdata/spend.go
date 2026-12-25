package costdata

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// SpendWindowDays is the summary window. Collection asks Cost Explorer for
// the last 30 days, so a longer window would mostly hold days that were never
// requested.
const SpendWindowDays = 30

// Spend returns spend over the last SpendWindowDays stored days for every
// enabled AWS connector, with each connector's coverage, so one that stored
// nothing is listed as unpriced.
func (s *Service) Spend(ctx context.Context) (SpendSummary, error) {
	rows, err := s.repo.ListWindow(ctx, SpendWindowDays)
	if err != nil {
		return SpendSummary{}, fmt.Errorf("Spend: %w", err)
	}
	connectors, err := s.repo.AWSConnectors(ctx)
	if err != nil {
		return SpendSummary{}, fmt.Errorf("Spend: %w", err)
	}
	statuses, err := s.Statuses(ctx)
	if err != nil {
		return SpendSummary{}, fmt.Errorf("Spend: %w", err)
	}
	return summarize(rows, connectors, statuses, SpendWindowDays), nil
}

// accountKey identifies the AWS account a row belongs to. A row that names no
// real account (stored before spend was keyed by account) stands for its
// connector's own account, which is all it can be.
func accountKey(r CostSnapshot) (string, bool) {
	if r.AccountID != "" && r.AccountID != r.ConnectorID {
		return r.AccountID, true
	}
	return r.ConnectorID, false
}

type spendKey struct {
	account, service string
	day              time.Time
}

// dedupe keeps one row per account, service and day: an account read by two
// connectors (its organization's management account and its own) counts
// once, from the most recent collection.
func dedupe(rows []CostSnapshot) []CostSnapshot {
	best := map[spendKey]CostSnapshot{}
	for _, r := range rows {
		acct, _ := accountKey(r)
		k := spendKey{acct, r.Service, r.PeriodDate}
		if cur, ok := best[k]; !ok || r.CollectedAt.After(cur.CollectedAt) {
			best[k] = r
		}
	}
	return slices.Collect(maps.Values(best))
}

// summarize folds stored rows into the summary. rows are already limited to
// the window by the repository; the window end is their newest day.
func summarize(rows []CostSnapshot, connectors []ConnectorRef, statuses []CollectStatus, windowDays int) SpendSummary {
	out := SpendSummary{WindowDays: windowDays}
	newest := map[string]time.Time{} // per connector: its newest stored day, provisional
	var first time.Time
	for _, r := range rows {
		if r.PeriodDate.After(out.WindowEnd) {
			out.WindowEnd = r.PeriodDate
		}
		if first.IsZero() || r.PeriodDate.Before(first) {
			first = r.PeriodDate
		}
		if r.CollectedAt.After(out.LastCollectedAt) {
			out.LastCollectedAt = r.CollectedAt
		}
		if r.PeriodDate.After(newest[r.ConnectorID]) {
			newest[r.ConnectorID] = r.PeriodDate
		}
	}
	out.Collected = len(rows) > 0
	out.Connectors = coverage(rows, connectors, statuses)
	if !out.Collected {
		return out
	}
	out.WindowStart = out.WindowEnd.AddDate(0, 0, -(windowDays - 1))
	if first.Before(out.WindowStart) {
		first = out.WindowStart
	}

	provisional := map[time.Time]bool{}
	lastComplete := out.WindowEnd
	for _, d := range newest {
		provisional[d] = true
		if d.Before(lastComplete) {
			lastComplete = d
		}
	}
	week := weekBounds(lastComplete.AddDate(0, 0, -1))

	dayIndex := func(d time.Time) int { return int(d.Sub(out.WindowStart).Hours() / 24) }
	out.Daily = make([]DailySpend, windowDays)
	dayAccounts := make([]map[string]bool, windowDays)
	for i := range out.Daily {
		out.Daily[i].Date = out.WindowStart.AddDate(0, 0, i)
		out.Daily[i].Provisional = provisional[out.Daily[i].Date]
		dayAccounts[i] = map[string]bool{}
	}

	services := map[string]*ServiceSpend{}
	accounts := map[string]*AccountSpend{}
	accountDays := map[string]map[time.Time]bool{}
	for _, r := range dedupe(rows) {
		i := dayIndex(r.PeriodDate)
		if i < 0 || i >= windowDays {
			continue
		}
		acct, known := accountKey(r)
		out.TotalUSD += r.CostUSD
		out.Daily[i].CostUSD += r.CostUSD
		dayAccounts[i][acct] = true

		svc := services[r.Service]
		if svc == nil {
			svc = &ServiceSpend{Service: r.Service}
			services[r.Service] = svc
		}
		svc.CostUSD += r.CostUSD
		switch {
		case within(r.PeriodDate, week.Last7Start, week.Last7End):
			svc.Last7USD += r.CostUSD
		case within(r.PeriodDate, week.Prior7Start, week.Prior7End):
			svc.Prior7USD += r.CostUSD
		}

		a := accounts[acct]
		if a == nil {
			a = &AccountSpend{AccountID: acct, AccountKnown: known}
			accounts[acct] = a
			accountDays[acct] = map[time.Time]bool{}
		}
		a.CostUSD += r.CostUSD
		accountDays[acct][r.PeriodDate] = true
		if r.PeriodDate.After(a.LatestDate) {
			a.LatestDate = r.PeriodDate
		}
	}
	for i := range out.Daily {
		out.Daily[i].Accounts = len(dayAccounts[i])
	}

	readBy := map[string]map[string]bool{} // account -> connectors that stored it
	for _, r := range rows {
		acct, _ := accountKey(r)
		if readBy[acct] == nil {
			readBy[acct] = map[string]bool{}
		}
		readBy[acct][r.ConnectorID] = true
	}
	for acct, a := range accounts {
		a.DaysReported = len(accountDays[acct])
		a.Connectors = slices.Sorted(maps.Keys(readBy[acct]))
		out.Accounts = append(out.Accounts, *a)
	}
	slices.SortFunc(out.Accounts, func(a, b AccountSpend) int {
		return cmp.Or(cmp.Compare(b.CostUSD, a.CostUSD), strings.Compare(a.AccountID, b.AccountID))
	})

	for _, svc := range services {
		out.Services = append(out.Services, *svc)
	}
	slices.SortFunc(out.Services, func(a, b ServiceSpend) int {
		return cmp.Or(cmp.Compare(b.CostUSD, a.CostUSD), strings.Compare(a.Service, b.Service))
	})

	out.Week = weekChange(week, out.Daily, dayAccounts, first)
	return out
}

// weekBounds puts the two weeks before and including lastComplete.
func weekBounds(lastComplete time.Time) WeekChange {
	return WeekChange{
		Last7Start:  lastComplete.AddDate(0, 0, -6),
		Last7End:    lastComplete,
		Prior7Start: lastComplete.AddDate(0, 0, -13),
		Prior7End:   lastComplete.AddDate(0, 0, -7),
	}
}

// weekChange fills the two weekly totals and decides whether they compare:
// all 14 days on or after the first stored day, each reported by the same set
// of accounts.
func weekChange(w WeekChange, daily []DailySpend, dayAccounts []map[string]bool, firstStored time.Time) WeekChange {
	if w.Prior7Start.Before(firstStored) {
		w.Reason = "fewer than 14 complete days are stored"
		return w
	}
	var set map[string]bool
	for i, d := range daily {
		if d.Date.Before(w.Prior7Start) || d.Date.After(w.Last7End) {
			continue
		}
		if set == nil {
			set = dayAccounts[i]
		}
		if len(dayAccounts[i]) == 0 || !maps.Equal(set, dayAccounts[i]) {
			w.Reason = "the accounts reporting changed during these two weeks, so a difference could be coverage, not spend"
			return w
		}
		if within(d.Date, w.Last7Start, w.Last7End) {
			w.Last7USD += d.CostUSD
		} else {
			w.Prior7USD += d.CostUSD
		}
	}
	w.Known = true
	return w
}

func within(d, from, to time.Time) bool { return !d.Before(from) && !d.After(to) }

// coverage lists every enabled AWS connector, collected or not. One with no
// rows in the window is unpriced; its collection outcome says why.
func coverage(rows []CostSnapshot, connectors []ConnectorRef, statuses []CollectStatus) []ConnectorCoverage {
	status := map[string]CollectStatus{}
	for _, st := range statuses {
		status[st.ConnectorID] = st
	}
	accts := map[string]map[string]bool{}
	latest := map[string]time.Time{}
	for _, r := range rows {
		acct, _ := accountKey(r)
		if accts[r.ConnectorID] == nil {
			accts[r.ConnectorID] = map[string]bool{}
		}
		accts[r.ConnectorID][acct] = true
		if r.PeriodDate.After(latest[r.ConnectorID]) {
			latest[r.ConnectorID] = r.PeriodDate
		}
	}
	out := make([]ConnectorCoverage, 0, len(connectors))
	for _, c := range connectors {
		st := status[c.ID]
		cov := ConnectorCoverage{
			ConnectorID: c.ID,
			Name:        c.Name,
			Outcome:     st.Outcome,
			Priced:      len(accts[c.ID]) > 0,
			Accounts:    len(accts[c.ID]),
			LatestDate:  latest[c.ID],
		}
		if st.AccountKnown() {
			cov.AccountID, cov.AccountKnown = st.AccountID, true
		}
		out = append(out, cov)
	}
	slices.SortStableFunc(out, func(a, b ConnectorCoverage) int {
		if a.Priced != b.Priced {
			if a.Priced {
				return -1
			}
			return 1
		}
		return 0
	})
	return out
}
