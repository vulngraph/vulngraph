//go:build integration

package costdata

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func usageRowsOf(t *testing.T, repo *PGRepo, id string) []UsageSnapshot {
	t.Helper()
	all, err := repo.ListUsageWindow(context.Background())
	require.NoError(t, err)
	var out []UsageSnapshot
	for _, r := range all {
		if r.ConnectorID == id {
			out = append(out, r)
		}
	}
	return out
}

// Usage rows are read only inside the connector's last answered window, an
// upsert replaces a revised day, and a failed query clears the window so its
// rows are not judged.
func TestPGRepo_UsageRoundTrip(t *testing.T) {
	ctx := context.Background()
	repo, pool := testRepo(t)
	id := insertConnector(t, pool)
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM cost_usage_snapshots WHERE connector_id = $1", id) })

	end := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
	start := end.AddDate(0, 0, -29)
	row := UsageSnapshot{ConnectorID: id, AccountID: "111111111111", Family: UsageFamilyBedrock, UsageType: "USE1-x", CostUSD: 10, UsageQty: 5, PeriodDate: end}
	before := row
	before.PeriodDate = start.AddDate(0, 0, -1)
	require.NoError(t, repo.SaveUsageSnapshots(ctx, []UsageSnapshot{row, before}))
	row.CostUSD = 12.5
	require.NoError(t, repo.SaveUsageSnapshots(ctx, []UsageSnapshot{row}))

	require.Empty(t, usageRowsOf(t, repo, id), "no answered window yet: nothing is read")
	seen, err := repo.UsageTypesSeen(ctx)
	require.NoError(t, err)
	var first time.Time
	for _, s := range seen {
		if s.Family == UsageFamilyBedrock && s.UsageType == "USE1-x" {
			first = s.FirstDay
		}
	}
	require.True(t, first.Equal(before.PeriodDate), "regions in use are read from every stored row, answered window or not")

	at := time.Now().UTC().Truncate(time.Microsecond)
	require.NoError(t, repo.SaveUsageStatus(ctx, UsageStatus{ConnectorID: id, Outcome: OutcomeOK, AttemptAt: at, WindowStart: start, WindowEnd: end}))
	got := usageRowsOf(t, repo, id)
	require.Len(t, got, 1, "the row before the window is not read")
	require.InDelta(t, 12.5, got[0].CostUSD, 1e-9, "the revised day replaced the first")

	statuses, err := repo.ListUsageStatuses(ctx)
	require.NoError(t, err)
	var st UsageStatus
	for _, s := range statuses {
		if s.ConnectorID == id {
			st = s
		}
	}
	require.True(t, st.Answered())
	require.True(t, st.WindowEnd.Equal(end))

	require.NoError(t, repo.SaveUsageStatus(ctx, UsageStatus{ConnectorID: id, Outcome: OutcomeAPIError, AttemptAt: at.Add(time.Hour)}))
	require.Empty(t, usageRowsOf(t, repo, id), "a failed query leaves no window to read")
}

func TestPGRepo_AccountFirstSeen(t *testing.T) {
	ctx := context.Background()
	repo, pool := testRepo(t)
	id := insertConnector(t, pool)
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM cost_snapshots WHERE connector_id = $1", id) })

	day := time.Now().UTC().Truncate(24 * time.Hour)
	acct := "333333333333"
	require.NoError(t, repo.SaveSnapshots(ctx, []CostSnapshot{
		{ConnectorID: id, AccountID: acct, Service: "Amazon S3", CostUSD: 1, PeriodDate: day.AddDate(0, 0, -20)},
		{ConnectorID: id, AccountID: acct, Service: "AWS Lambda", CostUSD: 1, PeriodDate: day.AddDate(0, 0, -3)},
	}))
	first, err := repo.AccountFirstSeen(ctx)
	require.NoError(t, err)
	require.True(t, first[acct].Equal(day.AddDate(0, 0, -20)))
}
