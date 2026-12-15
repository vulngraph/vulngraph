package asset

import (
	"context"
	"fmt"
	"slices"
	"time"
)

// MaxAttributionGroups bounds the (repo, path) groups one account's attribution
// reads. An account with more is Truncated: its distribution is not known.
const MaxAttributionGroups = 2000

// AttributionGroup is the live resources of an account that one repo declares at
// one path, and the CODEOWNERS team that repo names for that path.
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
// strongest edge. Tags play no part.
type AccountAttribution struct {
	Account string
	// NewestSeen is the newest observation of any live resource in the account;
	// zero when it has none.
	NewestSeen time.Time
	Groups     []AttributionGroup
	// Truncated: the account has more than MaxAttributionGroups groups, so
	// Groups is a prefix and any share computed from it is not the account's.
	Truncated bool
}

// AccountAttribution reads the IaC attribution of one account. A failed read is
// an error, never an empty distribution.
func (s *Service) AccountAttribution(ctx context.Context, account string) (AccountAttribution, error) {
	out := AccountAttribution{Account: account}
	if account == "" {
		return out, fmt.Errorf("AccountAttribution: account is required")
	}
	seen, err := s.repo.AccountNewestSeen(ctx, account)
	if err != nil {
		return out, fmt.Errorf("AccountAttribution: %w", err)
	}
	out.NewestSeen = seen
	groups, err := s.repo.AccountIaCGroups(ctx, account, MaxAttributionGroups+1)
	if err != nil {
		return out, fmt.Errorf("AccountAttribution: %w", err)
	}
	if len(groups) > MaxAttributionGroups {
		out.Truncated = true
		groups = groups[:MaxAttributionGroups]
	}
	repoIDs := make([]string, 0, len(groups))
	for _, g := range groups {
		if !slices.Contains(repoIDs, g.Repo) {
			repoIDs = append(repoIDs, g.Repo)
		}
	}
	repos := map[string]Asset{}
	if len(repoIDs) > 0 {
		found, err := s.repo.ByIDs(ctx, repoIDs)
		if err != nil {
			return out, fmt.Errorf("AccountAttribution: repos: %w", err)
		}
		for _, r := range found {
			repos[r.ID] = r
		}
	}
	for _, g := range groups {
		ag := AttributionGroup{Repo: g.Repo, Path: g.Path, Resources: g.Resources, Samples: slices.Sorted(slices.Values(g.Samples))}
		if repo, ok := repos[g.Repo]; ok {
			if state, team, _ := codeownersFor(repo, g.Path); state == CodeownersMatched {
				ag.Team = team
			}
		}
		out.Groups = append(out.Groups, ag)
	}
	return out, nil
}

// AttributedAccounts returns up to limit account ids after the cursor (empty for
// the first page), in order, with at least minResources IaC-attributed resources.
func (s *Service) AttributedAccounts(ctx context.Context, after string, minResources, limit int) ([]string, error) {
	out, err := s.repo.AttributedAccounts(ctx, after, minResources, limit)
	if err != nil {
		return nil, fmt.Errorf("AttributedAccounts: %w", err)
	}
	return out, nil
}
