package github

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/collect"
)

// A repository a batch was planned to read that its own listing did not
// return (deleted since the plan, or a listing that drifted between pages)
// is unread and the part partial for a cause no budget explains: never
// dropped as if there were nothing to read.
func TestCollectScopes_PlannedRepoMissingFromItsListingIsUnread(t *testing.T) {
	c := newTestCollector(fakeGitHub(t, 3))
	p, err := c.CollectScopes(context.Background(), validConfig(t), []string{"org/repo0", "org/gone"})
	require.NoError(t, err)
	assert.Contains(t, p.Result.UnreadScopes, "org/gone")
	assert.NotContains(t, p.Result.ReadScopes, "org/gone")
	assert.True(t, p.Result.Partial)
	assert.False(t, p.Result.BudgetOnly, "a listing that dropped a repository is no budget")
	assert.Contains(t, p.Result.ReadScopes, "org/repo0")
}

// The installation's listings are claimed only when the parts together read
// every repository the installation unit listed. A repository no part read,
// though no part named it unread (one the plan missed), still keeps them
// unclaimed: they would retire its workflows and tokens and close its
// findings for its absence.
func TestJoin_ClaimsOnlyWhenThePartsReadEveryListedRepo(t *testing.T) {
	srv := fakeGitHub(t, 6)
	c := newTestCollector(srv)
	units := testUnits(6, 3)
	// The plan missed org/repo5: no batch reads it.
	units[2] = slices.DeleteFunc(slices.Clone(units[2]), func(s string) bool { return s == "org/repo5" })
	res, err := c.Join(context.Background(), nil, collectUnits(t, background, c, units), nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"org/repo5"}, res.UnreadScopes, "no part named it unread; the join does, from the listing")
	assert.True(t, res.Partial, "a sweep that left a listed repository unread is partial")
	assert.False(t, res.BudgetOnly, "a repository read by no batch is a gap, not a budget")
	for _, se := range res.CompletedEnumerations {
		assert.False(t, strings.HasPrefix(se.Scope, testInstallation+"/"), "an installation-wide claim with a listed repository unread: %s", se.Scope)
	}

	complete, err := c.Join(context.Background(), nil, collectUnits(t, background, c, testUnits(6, 3)), nil)
	require.NoError(t, err)
	assert.True(t, slices.ContainsFunc(complete.CompletedEnumerations, func(se collect.ScopeEnumeration) bool {
		return se.Scope == testInstallation+"/github:workflows" || se.Scope == testInstallation+"/github:repos"
	}), "with every listed repository read the claims stand")
}
