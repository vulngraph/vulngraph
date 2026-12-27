package github

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/forget"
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

// The sync checks a claim's count against each type it names, so every
// audited claim names one type with that type's own row count. A count
// summed over a family's types (a repository's workflows and the cloud
// access they declare) read as undelivered for every repository holding
// more than one of them.
func TestSweep_EveryClaimCountsItsOwnType(t *testing.T) {
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": newDerivationRepo("tree-1"), "org/other": newDerivationRepo("tree-o")})
	res := derivationSync(t, estate, nil, derivationConfig(t), derivationState())
	claimed := map[string]int{}
	for _, se := range res.CompletedEnumerations {
		sc, ok := forget.ParseScope(se.Scope)
		if !ok {
			continue
		}
		require.Len(t, se.Types, 1, se.Scope)
		delivered := 0
		for _, a := range res.Assets {
			if a.Type == se.Types[0] && (!sc.Family.RegionScoped || a.Region == sc.Region) {
				delivered++
			}
		}
		assert.Equal(t, delivered, se.Count, "%s %s", se.Scope, se.Types[0])
		claimed[se.Scope+" "+se.Types[0]] = se.Count
	}
	// The fixture's workflow declares AWS access: two types in one repository.
	assert.Equal(t, 1, claimed["org/app/"+repoWorkflowsFamily+" github_workflow"])
	assert.Equal(t, 1, claimed["org/app/"+repoWorkflowsFamily+" declared_ci_access"])
	for _, typ := range repoWorkflowTypes {
		assert.Contains(t, claimed, testInstallation+"/github:workflows "+typ)
	}
	assert.Equal(t, 2, claimed[testInstallation+"/github:workflows declared_ci_access"])
}

// A part's carry written before workflow counts were carried proves no
// count, so the join leaves the installation's workflows (and the token
// scopes read with them) to the next sweep rather than claim them at zero.
func TestJoin_CarryWithoutWorkflowCountsClaimsNoWorkflows(t *testing.T) {
	claims := func(carry string) []string {
		res, err := New().Join(context.Background(), nil, []collect.Part{{Carry: []byte(carry), Scopes: []string{testInstallation}}}, nil)
		require.NoError(t, err)
		var scopes []string
		for _, se := range res.CompletedEnumerations {
			scopes = append(scopes, se.Scope+" "+strings.Join(se.Types, ","))
		}
		return scopes
	}
	old := claims(`{"installation":true,"installation_id":"` + testInstallation + `","workflows_complete":true,"workflow_assets":5,"app_coverage":"complete"}`)
	assert.Contains(t, old, testInstallation+"/github:repos github_repo")
	for _, s := range old {
		assert.False(t, strings.Contains(s, "/github:workflows ") || strings.Contains(s, "/github:tokens "), s)
	}

	now := claims(`{"installation":true,"installation_id":"` + testInstallation + `","workflows_complete":true,"workflow_counts":{},"app_coverage":"complete","app_installations":2}`)
	assert.Contains(t, now, testInstallation+"/github:workflows github_workflow")
	assert.Contains(t, now, testInstallation+"/github:tokens github_app_token_scope")
	assert.Contains(t, now, testInstallation+"/github:installations github_app_installation")
	assert.Contains(t, now, testInstallation+"/github:installations github_app_grant")
}
