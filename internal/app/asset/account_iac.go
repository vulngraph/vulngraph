package asset

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"
)

// ErrNoRollup: an account has no current IaC rollup, because nothing is attributed
// to it or because the rollup job has not run within RollupMaxAge. The two are
// not told apart, and neither is read as an answer.
var ErrNoRollup = errors.New("asset: no current IaC rollup for the account")

// AttributionGroup is the live resources of an account that one repo declares at
// one path, and the CODEOWNERS team that repo names for that path. Path is empty
// for resources whose edge names no file, and for paths the rollup did not keep
// apart.
type AttributionGroup struct {
	Repo string
	Path string
	// Team is the normalized CODEOWNERS team; empty when the repo is not in
	// inventory, has no CODEOWNERS, or no rule covers the path.
	Team      string
	Resources int
	Samples   []string
}

// AccountAttribution is how an account's live resources split across the repos
// whose IaC declares them (defined_in edges drawn by the Terraform and
// Kubernetes-manifest correlators), each resource counted once under its
// strongest edge. Tags play no part. It is read from the hourly rollup.
type AccountAttribution struct {
	Account string
	// NewestSeen is the newest observation of any attributed resource.
	NewestSeen time.Time
	Groups     []AttributionGroup
	// Truncated: the account has more repos than the rollup keeps, so Groups does
	// not add up to the account's resources and no share of it is the account's.
	Truncated bool
}

// RollupStats is what one run of the rollup wrote.
type RollupStats struct {
	Accounts int
	Rows     int
}

// RefreshAccountIaCRollup recomputes the rollup of every account from the
// graph in one aggregation and stores it under one computed_at. A failure leaves
// the previous rows in place; readers stop trusting them after RollupMaxAge.
func (s *Service) RefreshAccountIaCRollup(ctx context.Context) (RollupStats, error) {
	groups, err := s.repo.EstateIaCGroups(ctx, rollupMaxGroups+1)
	if err != nil {
		return RollupStats{}, fmt.Errorf("RefreshAccountIaCRollup: %w", err)
	}
	if len(groups) > rollupMaxGroups {
		return RollupStats{}, fmt.Errorf("RefreshAccountIaCRollup: more than %d account, repo and path groups", rollupMaxGroups)
	}
	at := s.now()
	rows := foldRollup(groups, at)
	if len(rows) > 0 {
		if err := s.repo.WriteAccountIaCRollup(ctx, rows); err != nil {
			return RollupStats{}, fmt.Errorf("RefreshAccountIaCRollup: %w", err)
		}
		// The markers go in last, in their own insert: an account whose data rows
		// were only partly stored has no marker for this run, and readers keep
		// to a run that has one.
		if err := s.repo.WriteAccountIaCRollup(ctx, runMarkers(rows, at)); err != nil {
			return RollupStats{}, fmt.Errorf("RefreshAccountIaCRollup: markers: %w", err)
		}
	}
	accounts := map[string]bool{}
	for _, r := range rows {
		accounts[r.Account] = true
	}
	return RollupStats{Accounts: len(accounts), Rows: len(rows)}, nil
}

// foldRollup bounds the groups per account: a repo keeps its MaxRollupPaths
// largest paths apart and folds the rest into its empty-path row, and an account
// keeps its MaxRollupRepos largest repos, summarising the others in a row with an
// empty repo. The rows of one repo always add up to its resources.
func foldRollup(groups []RollupRow, at time.Time) []RollupRow {
	type key struct{ account, repo string }
	byRepo := map[key][]RollupRow{}
	var order []key
	for _, g := range groups {
		k := key{g.Account, g.Repo}
		if _, ok := byRepo[k]; !ok {
			order = append(order, k)
		}
		byRepo[k] = append(byRepo[k], g)
	}
	type repoRows struct {
		total int
		rows  []RollupRow
	}
	perAccount := map[string][]repoRows{}
	for _, k := range order {
		in := byRepo[k]
		sort.SliceStable(in, func(i, j int) bool { return in[i].Resources > in[j].Resources })
		var kept []RollupRow
		rest := RollupRow{Account: k.account, Repo: k.repo}
		total := 0
		for _, g := range in {
			total += g.Resources
			if g.Path != "" && len(kept) < MaxRollupPaths {
				kept = append(kept, g)
				continue
			}
			rest.Resources += g.Resources
			rest.Samples = append(rest.Samples, g.Samples...)
			if g.NewestSeen.After(rest.NewestSeen) {
				rest.NewestSeen = g.NewestSeen
			}
		}
		if rest.Resources > 0 {
			rest.Samples = capSamples(rest.Samples)
			kept = append(kept, rest)
		}
		perAccount[k.account] = append(perAccount[k.account], repoRows{total, kept})
	}
	accounts := make([]string, 0, len(perAccount))
	for a := range perAccount {
		accounts = append(accounts, a)
	}
	slices.Sort(accounts)
	var out []RollupRow
	for _, account := range accounts {
		repos := perAccount[account]
		sort.SliceStable(repos, func(i, j int) bool {
			if repos[i].total != repos[j].total {
				return repos[i].total > repos[j].total
			}
			return repos[i].rows[0].Repo < repos[j].rows[0].Repo
		})
		var seen time.Time
		for i, r := range repos {
			for _, row := range r.rows {
				if row.NewestSeen.After(seen) {
					seen = row.NewestSeen
				}
				if i < MaxRollupRepos {
					row.ComputedAt = at
					out = append(out, row)
				}
			}
		}
		if len(repos) > MaxRollupRepos {
			dropped := 0
			for _, r := range repos[MaxRollupRepos:] {
				dropped += r.total
			}
			out = append(out, RollupRow{Account: account, Resources: dropped, NewestSeen: seen, ComputedAt: at})
		}
	}
	return out
}

// runMarkers closes each account's rows of a run: a marker row stamped with the
// run's time whose resources is the number of data rows written for the account.
func runMarkers(rows []RollupRow, at time.Time) []RollupRow {
	count := map[string]int{}
	seen := map[string]time.Time{}
	for _, r := range rows {
		count[r.Account]++
		if r.NewestSeen.After(seen[r.Account]) {
			seen[r.Account] = r.NewestSeen
		}
	}
	accounts := make([]string, 0, len(count))
	for a := range count {
		accounts = append(accounts, a)
	}
	slices.Sort(accounts)
	out := make([]RollupRow, len(accounts))
	for i, a := range accounts {
		out[i] = RollupRow{Account: a, Repo: RollupRunMarker, Resources: count[a], NewestSeen: seen[a], ComputedAt: at}
	}
	return out
}

func capSamples(ids []string) []string {
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if len(ids) > rollupSamples {
		ids = ids[:rollupSamples]
	}
	return ids
}

// AccountAttributions reads the current rollup of each account, with the
// CODEOWNERS team of every repo and path. An account with no current, complete
// rollup is absent from the result: no marker row, a marker older than
// RollupMaxAge, or a run whose data rows are not the number its marker names.
// A read that returned as many rows as it could is cut, so every account in it
// is Truncated.
func (s *Service) AccountAttributions(ctx context.Context, accounts []string) (map[string]AccountAttribution, error) {
	limit := RollupReadLimit(len(accounts))
	rows, err := s.repo.AccountIaCRollup(ctx, accounts, limit)
	if err != nil {
		return nil, fmt.Errorf("AccountAttributions: %w", err)
	}
	cut := len(rows) >= limit
	now := s.now()
	type run struct {
		expected int
		seen     map[[2]string]RollupRow
	}
	runs := map[string]*run{}
	for _, r := range rows {
		if now.Sub(r.ComputedAt) > RollupMaxAge {
			continue
		}
		cur := runs[r.Account]
		if cur == nil {
			cur = &run{expected: -1, seen: map[[2]string]RollupRow{}}
			runs[r.Account] = cur
		}
		if r.Repo == RollupRunMarker {
			cur.expected = r.Resources
			continue
		}
		cur.seen[[2]string{r.Repo, r.Path}] = r
	}
	var current []RollupRow
	var repoIDs []string
	for _, cur := range runs {
		if cur.expected != len(cur.seen) {
			continue
		}
		for _, r := range cur.seen {
			current = append(current, r)
			if r.Repo != "" && !slices.Contains(repoIDs, r.Repo) {
				repoIDs = append(repoIDs, r.Repo)
			}
		}
	}
	repos := map[string]Asset{}
	if len(repoIDs) > 0 {
		found, err := s.repo.ByIDs(ctx, repoIDs)
		if err != nil {
			return nil, fmt.Errorf("AccountAttributions: repos: %w", err)
		}
		for _, a := range found {
			repos[a.ID] = a
		}
	}
	out := map[string]AccountAttribution{}
	for _, r := range current {
		att := out[r.Account]
		att.Account = r.Account
		att.Truncated = att.Truncated || cut
		if r.NewestSeen.After(att.NewestSeen) {
			att.NewestSeen = r.NewestSeen
		}
		if r.Repo == "" {
			att.Truncated = true
			out[r.Account] = att
			continue
		}
		g := AttributionGroup{Repo: r.Repo, Path: r.Path, Resources: r.Resources, Samples: slices.Sorted(slices.Values(r.Samples))}
		if repo, ok := repos[r.Repo]; ok {
			if state, team, _ := codeownersFor(repo, r.Path); state == CodeownersMatched {
				g.Team = team
			}
		}
		att.Groups = append(att.Groups, g)
		out[r.Account] = att
	}
	for account, att := range out {
		sort.SliceStable(att.Groups, func(i, j int) bool {
			a, b := att.Groups[i], att.Groups[j]
			if a.Resources != b.Resources {
				return a.Resources > b.Resources
			}
			return a.Repo+"\x00"+a.Path < b.Repo+"\x00"+b.Path
		})
		out[account] = att
	}
	return out, nil
}

// AccountAttribution reads one account's rollup; ErrNoRollup when it has no
// current one.
func (s *Service) AccountAttribution(ctx context.Context, account string) (AccountAttribution, error) {
	if account == "" {
		return AccountAttribution{}, fmt.Errorf("AccountAttribution: account is required")
	}
	all, err := s.AccountAttributions(ctx, []string{account})
	if err != nil {
		return AccountAttribution{}, fmt.Errorf("AccountAttribution: %w", err)
	}
	att, ok := all[account]
	if !ok {
		return AccountAttribution{Account: account}, fmt.Errorf("AccountAttribution: %w", ErrNoRollup)
	}
	return att, nil
}

// AttributedAccounts returns up to limit account ids after the cursor (empty for
// the first page), in order, whose current rollup holds at least minResources.
func (s *Service) AttributedAccounts(ctx context.Context, after string, minResources, limit int) ([]string, error) {
	out, err := s.repo.AttributedAccounts(ctx, after, minResources, limit)
	if err != nil {
		return nil, fmt.Errorf("AttributedAccounts: %w", err)
	}
	return out, nil
}
