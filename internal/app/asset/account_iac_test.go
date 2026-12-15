package asset

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type iacRepo struct {
	*fakeRepo
	groups   []RollupRow
	rollup   []RollupRow
	groupErr error
	readErr  error
	writeErr error
	written  []RollupRow
	batches  []int
	limits   []int
	readCaps []int
}

func (r *iacRepo) EstateIaCGroups(_ context.Context, limit int) ([]RollupRow, error) {
	r.limits = append(r.limits, limit)
	return r.groups, r.groupErr
}

func (r *iacRepo) WriteAccountIaCRollup(_ context.Context, rows []RollupRow) error {
	r.written = append(r.written, rows...)
	r.batches = append(r.batches, len(rows))
	return r.writeErr
}

func (r *iacRepo) AccountIaCRollup(_ context.Context, _ []string, limit int) ([]RollupRow, error) {
	r.readCaps = append(r.readCaps, limit)
	return r.rollup, r.readErr
}

func marker(account string, expected int, at time.Time) RollupRow {
	return RollupRow{Account: account, Repo: RollupRunMarker, Resources: expected, NewestSeen: rollupNow.Add(-time.Hour), ComputedAt: at}
}

var rollupNow = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

func newIaCService(repo *iacRepo) *Service {
	svc := NewService(repo)
	svc.now = func() time.Time { return rollupNow }
	return svc
}

func row(account, repo, path string, n int, at time.Time) RollupRow {
	return RollupRow{Account: account, Repo: repo, Path: path, Resources: n, NewestSeen: rollupNow.Add(-time.Hour), ComputedAt: at}
}

func TestFoldRollup_KeepsTheLargestPathsAndFoldsTheRestIntoTheRepo(t *testing.T) {
	var groups []RollupRow
	for i := range MaxRollupPaths + 5 {
		g := row("111", "acme/mono", fmt.Sprintf("stacks/s%02d/main.tf", i), 10-min(i, 9), rollupNow)
		g.Samples = []string{fmt.Sprintf("r%02d", i)}
		groups = append(groups, g)
	}
	none := row("111", "acme/mono", "", 7, rollupNow)
	none.Samples = []string{"tf-1"}
	groups = append(groups, none)
	total := 0
	for _, g := range groups {
		total += g.Resources
	}

	rows := foldRollup(groups, rollupNow)
	paths, sum := 0, 0
	var rest RollupRow
	for _, r := range rows {
		require.Equal(t, rollupNow, r.ComputedAt)
		sum += r.Resources
		if r.Path == "" {
			rest = r
		} else {
			paths++
		}
	}
	require.Equal(t, MaxRollupPaths, paths, "a monorepo with more files does not grow the rollup")
	require.Equal(t, total, sum, "the rows of a repo add up to its resources")
	require.Equal(t, 7+5, rest.Resources, "the empty-path row holds the no-path resources and the five folded paths")
	require.LessOrEqual(t, len(rest.Samples), rollupSamples)
}

func TestFoldRollup_AnAccountKeepsItsLargestReposAndSaysWhenItDroppedSome(t *testing.T) {
	var groups []RollupRow
	for i := range MaxRollupRepos + 3 {
		groups = append(groups, row("111", fmt.Sprintf("acme/r%03d", i), "", 1+i, rollupNow))
	}
	groups = append(groups, row("222", "acme/only", "", 4, rollupNow))
	rows := foldRollup(groups, rollupNow)

	var repos, dropped int
	for _, r := range rows {
		switch {
		case r.Account == "111" && r.Repo == "":
			dropped = r.Resources
		case r.Account == "111":
			repos++
		}
	}
	require.Equal(t, MaxRollupRepos, repos)
	require.Equal(t, 1+2+3, dropped, "the three smallest repos are summarised, not silently lost")
	for _, r := range rows {
		if r.Account == "111" && r.Repo != "" {
			require.Greater(t, r.Resources, 3, "the smallest were the ones dropped")
		}
	}
}

func TestRefreshAccountIaCRollup(t *testing.T) {
	repo := &iacRepo{fakeRepo: newFakeRepo(), groups: []RollupRow{row("111", "acme/infra", "", 3, time.Time{}), row("222", "acme/x", "", 1, time.Time{})}}
	stats, err := newIaCService(repo).RefreshAccountIaCRollup(context.Background())
	require.NoError(t, err)
	require.Equal(t, RollupStats{Accounts: 2, Rows: 2}, stats)
	require.Equal(t, []int{rollupMaxGroups + 1}, repo.limits)
	for _, r := range repo.written {
		require.Equal(t, rollupNow, r.ComputedAt, "one run, one computed_at")
	}
	require.Equal(t, []int{2, 2}, repo.batches, "the data rows go in first and the markers in their own insert after")
	require.Equal(t, RollupRunMarker, repo.written[2].Repo)
	require.Equal(t, 1, repo.written[2].Resources, "a marker says how many data rows its account has")

	boom := errors.New("clickhouse down")
	for name, r := range map[string]*iacRepo{
		"aggregation": {fakeRepo: newFakeRepo(), groupErr: boom},
		"write":       {fakeRepo: newFakeRepo(), groups: repo.groups, writeErr: boom},
	} {
		_, err := newIaCService(r).RefreshAccountIaCRollup(context.Background())
		require.ErrorIs(t, err, boom, name)
	}
	huge := &iacRepo{fakeRepo: newFakeRepo(), groups: make([]RollupRow, rollupMaxGroups+1)}
	_, err = newIaCService(huge).RefreshAccountIaCRollup(context.Background())
	require.Error(t, err, "an estate that outgrew the rollup fails the run, so the old rows go stale")
	require.Empty(t, huge.written)
}

func TestAccountAttributions(t *testing.T) {
	base := newFakeRepo()
	base.assets["acme/infra"] = Asset{ID: "acme/infra", Type: "github_repo", Metadata: map[string]string{
		MetaCodeowners: "* @acme/platform\n/stacks/db/ @acme/data\n",
	}}
	fresh := rollupNow.Add(-time.Hour)
	stale := rollupNow.Add(-RollupMaxAge - time.Minute)
	repo := &iacRepo{fakeRepo: base, rollup: []RollupRow{
		row("111", "acme/infra", "stacks/db/main.tf", 30, fresh),
		row("111", "acme/infra", "", 10, fresh),
		marker("111", 2, fresh),
		row("222", "acme/infra", "", 5, stale),
		marker("222", 1, stale),
		row("333", "acme/infra", "", 5, fresh),
		row("333", "", "", 7, fresh),
		marker("333", 2, fresh),
		// 555: a run whose data rows were not all stored, and 666: one never closed.
		row("555", "acme/infra", "", 5, fresh),
		marker("555", 2, fresh),
		row("666", "acme/infra", "", 5, fresh),
	}}
	got, err := newIaCService(repo).AccountAttributions(context.Background(), []string{"111", "222", "333", "444"})
	require.NoError(t, err)

	require.NotContains(t, got, "222", "a rollup older than the maximum age is no rollup")
	require.NotContains(t, got, "444")
	require.NotContains(t, got, "555", "a run with fewer data rows than its marker names is not complete")
	require.NotContains(t, got, "666", "a run with no marker is not complete")
	a := got["111"]
	require.False(t, a.Truncated)
	require.Len(t, a.Groups, 2)
	require.Equal(t, "data", a.Groups[0].Team, "the CODEOWNERS rule for the path")
	require.Equal(t, "platform", a.Groups[1].Team, "the catch-all rule for resources with no path")
	require.True(t, got["333"].Truncated, "an account with more repos than the rollup keeps is truncated")

	_, err = newIaCService(repo).AccountAttribution(context.Background(), "222")
	require.ErrorIs(t, err, ErrNoRollup)
	one, err := newIaCService(repo).AccountAttribution(context.Background(), "111")
	require.NoError(t, err)
	require.Len(t, one.Groups, 2)

	repo.readErr = errors.New("boom")
	_, err = newIaCService(repo).AccountAttributions(context.Background(), []string{"111"})
	require.ErrorIs(t, err, repo.readErr)
	_, err = newIaCService(repo).AccountAttribution(context.Background(), "")
	require.Error(t, err)
}

func TestAccountIaCQueriesAreBounded(t *testing.T) {
	q := estateIaCGroups
	require.NotContains(t, q, "FINAL")
	require.Contains(t, q, "argMax(JSONExtractString(properties, 'rule'), synced_at)", "the state is the rule, not the properties JSON")
	require.NotContains(t, q, "argMax(properties", "no whole properties JSON in the aggregation state")
	require.Contains(t, q, "conf != 'low'")
	require.Contains(t, q, "LIMIT ?")
	require.Equal(t, 2, strings.Count(q, "edge_type = 'defined_in'"))
	for _, rule := range IaCAttributionRules {
		require.Contains(t, q, "'"+rule+"'")
	}
	require.Contains(t, q, "HAVING argMax(JSONExtractString(properties, 'rule'), synced_at) IN", "the id set holds IaC edges only")
	s := rollupAggregateSettings
	require.Contains(t, s, "max_bytes_in_set")
	require.Less(t, 2*s["max_bytes_before_external_group_by"].(int64)+s["max_bytes_in_join"].(int64)+s["max_bytes_in_set"].(int64), s["max_memory_usage"].(int64),
		"two aggregations, the join and the set fit under the ceiling together")
	for name, read := range map[string]string{"read": accountIaCRollupRead, "accounts": attributedAccounts} {
		require.Contains(t, read, "account_iac_rollup", name)
		require.Contains(t, read, "max(computed_at) AS run_at", name)
		require.Contains(t, read, RollupRunMarker, name, "only the newest run, named by its marker")
		require.NotContains(t, read, "FINAL", name)
		require.NotContains(t, read, "graph_edges", name)
	}
	require.Contains(t, accountIaCRollupRead, "account_id IN (%[1]s)")
	require.Contains(t, attributedAccounts, fmt.Sprintf("INTERVAL %d SECOND", int(RollupMaxAge.Seconds())), "the account list uses the same maximum age as the reads")
}

func TestAccountAttributions_ACutReadIsTruncatedNeverComplete(t *testing.T) {
	fresh := rollupNow.Add(-time.Hour)
	repo := &iacRepo{fakeRepo: newFakeRepo()}
	limit := RollupReadLimit(1)
	repo.rollup = []RollupRow{marker("111", limit-1, fresh)}
	for i := range limit - 1 {
		repo.rollup = append(repo.rollup, row("111", fmt.Sprintf("acme/r%d", i), "", 1, fresh))
	}
	require.Len(t, repo.rollup, limit, "the read returned as many rows as it may")

	got, err := newIaCService(repo).AccountAttributions(context.Background(), []string{"111"})
	require.NoError(t, err)
	require.True(t, got["111"].Truncated)
	require.Equal(t, []int{limit}, repo.readCaps)

	repo.rollup = []RollupRow{marker("111", 3, fresh), row("111", "acme/a", "", 1, fresh), row("111", "acme/b", "", 1, fresh), row("111", "acme/c", "", 1, fresh)}
	got, err = newIaCService(repo).AccountAttributions(context.Background(), []string{"111"})
	require.NoError(t, err)
	require.False(t, got["111"].Truncated, "below the limit it is complete")
}
