package github

import (
	"context"
	"encoding/json"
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
	assert.Contains(t, strings.Join(p.Result.PartialReasons, " "), "org/gone")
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
	assert.Contains(t, strings.Join(res.PartialReasons, " "), "org/repo5")
	for _, se := range res.CompletedEnumerations {
		assert.False(t, strings.HasPrefix(se.Scope, testInstallation+"/"), "an installation-wide claim with a listed repository unread: %s", se.Scope)
	}

	complete, err := c.Join(context.Background(), nil, collectUnits(t, background, c, testUnits(6, 3)), nil)
	require.NoError(t, err)
	assert.True(t, slices.ContainsFunc(complete.CompletedEnumerations, func(se collect.ScopeEnumeration) bool {
		return se.Scope == testInstallation+"/github:workflows" || se.Scope == testInstallation+"/github:repos"
	}), "with every listed repository read the claims stand")
}

func TestJoin_UnreadUnitsArePartialAndNotComplete(t *testing.T) {
	part := collect.Part{Carry: []byte(`{}`), Result: collect.Result{
		Partial: true, BudgetOnly: true, PartialReasons: []string{"budget"},
		UnreadScopes: []string{"org/a", "org/a"}, ReadScopes: []string{"org/b", "org/c"},
	}}
	part.Result.MarkComplete("org/b/github:sbom", []string{"package"}, 0)
	part.Result.MarkComplete("org/c/github:sbom", []string{"package"}, 0)
	res, err := New().Join(context.Background(), nil, []collect.Part{part}, []string{"org/b", "org/a", "org/b"})
	require.NoError(t, err)
	assert.True(t, res.Partial)
	assert.False(t, res.BudgetOnly)
	assert.Equal(t, []string{"org/a", "org/b"}, res.UnreadScopes)
	assert.Equal(t, []string{"org/c"}, res.ReadScopes)
	assert.Contains(t, strings.Join(res.PartialReasons, " "), "org/b")
	require.Len(t, res.CompletedEnumerations, 1)
	assert.Equal(t, "org/c/github:sbom", res.CompletedEnumerations[0].Scope)
}

func TestUnreadRepositoryNamesAreSortedAndBounded(t *testing.T) {
	names := []string{"org/z", "org/f", "org/d", "org/c", "org/b", "org/a", "org/e"}
	selection := unitSelection{repos: map[string]bool{}}
	for _, name := range names {
		selection.repos[name] = true
	}
	var result collect.Result
	unlisted(&result, selection)
	require.Equal(t, []string{"org/a", "org/b", "org/c", "org/d", "org/e", "org/f", "org/z"}, result.UnreadScopes)
	assert.Contains(t, result.PartialReasons[0], "org/a, org/b, org/c, org/d, org/e and 2 more")
	assert.NotContains(t, result.PartialReasons[0], "org/z")
	assert.Equal(t, "org/a, org/b, org/c, org/d, org/e and 2 more", scopeNames(names))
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

// During a rolling deploy a worker of the previous release can join this
// release's parts. It claims the installation's workflows and token scopes
// on workflow_assets, so a part still writes it, as the per-type counts
// summed: without it the claim would be one of zero rows, which no lost
// payload falls short of.
func TestPartCarry_KeepsWorkflowAssetsForThePreviousRelease(t *testing.T) {
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": newDerivationRepo("tree-1")})
	c := newTestCollector(estate.srv)
	part, err := c.CollectScopes(context.Background(), derivationConfig(t), []string{"org/app"})
	require.NoError(t, err)
	var carry struct {
		WorkflowAssets *int           `json:"workflow_assets"`
		WorkflowCounts map[string]int `json:"workflow_counts"`
	}
	require.NoError(t, json.Unmarshal(part.Carry, &carry))
	require.NotNil(t, carry.WorkflowAssets)
	sum := 0
	for _, n := range carry.WorkflowCounts {
		sum += n
	}
	require.Positive(t, sum, "fixture: the repository has workflow rows")
	require.Equal(t, sum, *carry.WorkflowAssets)

	// The join counts per type and ignores the sum.
	res, err := New().Join(context.Background(), nil, []collect.Part{{Scopes: []string{testInstallation}, Carry: []byte(
		`{"installation":true,"installation_id":"` + testInstallation + `","workflows_complete":true,"workflow_counts":{"github_workflow":2},"workflow_assets":99}`)}}, nil)
	require.NoError(t, err)
	for _, se := range res.CompletedEnumerations {
		if se.Scope == testInstallation+"/github:workflows" && se.Types[0] == "github_workflow" {
			require.Equal(t, 2, se.Count)
		}
	}
}

// A token scope's id names the App grant it resolved to, so a batch whose
// App inventory read was not complete writes unresolved ids for the same
// tokens. Claimed on that batch, the token scopes would retire every stored
// resolved id and close its findings as resource-gone: the installation
// claims them only when every part's App read was complete.
func TestJoin_TokenClaimNeedsEveryPartsAppRead(t *testing.T) {
	inst := `{"installation":true,"installation_id":"` + testInstallation + `","workflows_complete":true,"workflow_counts":{},"app_coverage":"complete","app_installations":1}`
	claims := func(batchCoverage string) []string {
		batch := `{"installation_id":"` + testInstallation + `","workflows_complete":true,"workflow_counts":{"github_app_token_scope":1}`
		if batchCoverage != "" {
			batch += `,"app_coverage":"` + batchCoverage + `"`
		}
		batch += `}`
		res, err := New().Join(context.Background(), nil, []collect.Part{
			{Scopes: []string{testInstallation}, Carry: []byte(inst)},
			{Scopes: []string{"org/app"}, Carry: []byte(batch)},
		}, nil)
		require.NoError(t, err)
		var scopes []string
		for _, se := range res.CompletedEnumerations {
			scopes = append(scopes, se.Scope+" "+strings.Join(se.Types, ","))
		}
		return scopes
	}
	tokens := testInstallation + "/github:tokens github_app_token_scope"
	assert.Contains(t, claims("complete"), tokens)
	for _, coverage := range []string{"partial", "unknown", ""} {
		got := claims(coverage)
		assert.NotContains(t, got, tokens, coverage)
		assert.Contains(t, got, testInstallation+"/github:workflows github_workflow", "the workflows still stand: their ids do not rest on the App read")
		assert.Contains(t, got, testInstallation+"/github:installations github_app_installation", "the installation part's own App read was complete")
	}
}
