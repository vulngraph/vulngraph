package costdata

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// SpendWindowDays is the summary window. Collection asks Cost Explorer for
// the last 30 days, so a longer window would mostly hold days that were never
// requested.
const SpendWindowDays = 30

// Spend returns billed spend over the last SpendWindowDays stored days for
// every enabled connector, with the collection status of each one so an
// account that stored nothing is listed as unpriced.
func (s *Service) Spend(ctx context.Context) (SpendSummary, error) {
	rows, err := s.repo.ListWindow(ctx, SpendWindowDays)
	if err != nil {
		return SpendSummary{}, fmt.Errorf("Spend: %w", err)
	}
	statuses, err := s.Statuses(ctx)
	if err != nil {
		return SpendSummary{}, fmt.Errorf("Spend: %w", err)
	}
	return summarize(rows, statuses, SpendWindowDays), nil
}

// summarize folds stored rows into the summary. rows are already limited to
// the window by the repository; the window end is their newest day.
func summarize(rows []CostSnapshot, statuses []CollectStatus, windowDays int) SpendSummary {
	out := SpendSummary{WindowDays: windowDays}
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
	}
	out.Collected = len(rows) > 0
	out.Accounts = accountsFrom(rows, statuses)
	if !out.Collected {
		return out
	}
	out.WindowStart = out.WindowEnd.AddDate(0, 0, -(windowDays - 1))

	dayIndex := func(d time.Time) int { return int(d.Sub(out.WindowStart).Hours() / 24) }
	out.Daily = make([]DailySpend, windowDays)
	dayAccounts := make([]map[string]bool, windowDays)
	for i := range out.Daily {
		out.Daily[i].Date = out.WindowStart.AddDate(0, 0, i)
		dayAccounts[i] = map[string]bool{}
	}

	week := weekBounds(out.WindowEnd)
	services := map[string]*ServiceSpend{}
	for _, r := range rows {
		i := dayIndex(r.PeriodDate)
		if i < 0 || i >= windowDays {
			continue
		}
		out.TotalUSD += r.CostUSD
		out.Daily[i].CostUSD += r.CostUSD
		dayAccounts[i][r.ConnectorID] = true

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
	}
	for i := range out.Daily {
		out.Daily[i].Accounts = len(dayAccounts[i])
	}

	for _, svc := range services {
		out.Services = append(out.Services, *svc)
	}
	slices.SortFunc(out.Services, func(a, b ServiceSpend) int {
		return cmp.Or(cmp.Compare(b.CostUSD, a.CostUSD), strings.Compare(a.Service, b.Service))
	})

	if first.Before(out.WindowStart) {
		first = out.WindowStart
	}
	out.Week = weekChange(week, out.Daily, first)
	return out
}

func weekBounds(end time.Time) WeekChange {
	return WeekChange{
		Last7Start:  end.AddDate(0, 0, -7),
		Last7End:    end.AddDate(0, 0, -1),
		Prior7Start: end.AddDate(0, 0, -14),
		Prior7End:   end.AddDate(0, 0, -8),
	}
}

// weekChange fills the two weekly totals and decides whether they compare:
// all 14 days on or after the first stored day, each reported by the same
// number of accounts.
func weekChange(w WeekChange, daily []DailySpend, firstStored time.Time) WeekChange {
	if w.Prior7Start.Before(firstStored) {
		w.Reason = "fewer than 14 complete days are stored"
		return w
	}
	accounts := -1
	for _, d := range daily {
		if d.Date.Before(w.Prior7Start) || d.Date.After(w.Last7End) {
			continue
		}
		if accounts == -1 {
			accounts = d.Accounts
		}
		if d.Accounts == 0 || d.Accounts != accounts {
			w.Reason = "the number of accounts reporting changed during these two weeks, so a difference could be coverage, not spend"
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

// accountsFrom lists every connector that has a collection status or stored
// rows. One with no rows in the window is unpriced.
func accountsFrom(rows []CostSnapshot, statuses []CollectStatus) []AccountSpend {
	byID := map[string]*AccountSpend{}
	days := map[string]map[time.Time]bool{}
	for _, st := range statuses {
		byID[st.ConnectorID] = &AccountSpend{
			ConnectorID:  st.ConnectorID,
			AccountID:    st.AccountID,
			AccountKnown: st.AccountKnown(),
			Outcome:      st.Outcome,
		}
	}
	for _, r := range rows {
		a := byID[r.ConnectorID]
		if a == nil {
			a = &AccountSpend{ConnectorID: r.ConnectorID}
			byID[r.ConnectorID] = a
		}
		if !a.AccountKnown && r.AccountID != "" && r.AccountID != r.ConnectorID {
			a.AccountID, a.AccountKnown = r.AccountID, true
		}
		a.Priced = true
		a.CostUSD += r.CostUSD
		if r.PeriodDate.After(a.LatestDate) {
			a.LatestDate = r.PeriodDate
		}
		if days[r.ConnectorID] == nil {
			days[r.ConnectorID] = map[time.Time]bool{}
		}
		days[r.ConnectorID][r.PeriodDate] = true
	}
	out := make([]AccountSpend, 0, len(byID))
	for id, a := range byID {
		a.DaysReported = len(days[id])
		out = append(out, *a)
	}
	slices.SortFunc(out, func(a, b AccountSpend) int {
		if a.Priced != b.Priced {
			if a.Priced {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(b.CostUSD, a.CostUSD), strings.Compare(a.ConnectorID, b.ConnectorID))
	})
	return out
}
