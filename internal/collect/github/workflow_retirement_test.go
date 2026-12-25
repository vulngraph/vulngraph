package github

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/collect"
)

// workflowReader is a collector whose workflow directory and files are served
// from maps; a path in unreadable fails, and listed false fails the listing.
func workflowReader(files map[string]string, unreadable map[string]bool, listed *bool) *Collector {
	c := New()
	c.workflowTree = func(context.Context, string, string, repo) ([]string, bool) {
		var paths []string
		for p := range files {
			paths = append(paths, p)
		}
		return paths, *listed
	}
	c.workflowFile = func(_ context.Context, _, _ string, _ repo, path string) (string, bool) {
		return files[path], !unreadable[path]
	}
	return c
}

// workflow_coverage read unknown with nothing saying why: the reason names the file that could not be parsed or read, an
// archived or empty repository, or a directory that could not be listed.
func TestWorkflowCoverageNamesItsReason(t *testing.T) {
	const ok, bad = ".github/workflows/ci.yml", ".github/workflows/broken.yml"
	listed := true
	files := map[string]string{ok: "on: push\njobs:\n  ok:\n    steps: []\n", bad: "jobs: [invalid"}
	c := workflowReader(files, map[string]bool{}, &listed)
	apps := appInventory{ID: "apps", Snapshot: appSnapshot{Coverage: "complete"}}
	repos := []repo{
		{FullName: "example-org/app", Visibility: "private", DefaultBranch: "main"},
		{FullName: "example-org/old", Visibility: "private", DefaultBranch: "main", Archived: true},
		{FullName: "example-org/empty", Visibility: "private"},
	}
	inv := c.collectWorkflowVisibility(t.Context(), "base", "token", repos, nil, apps)

	app := inv.Metadata["example-org/app"]
	require.Equal(t, "unknown", app["workflow_coverage"])
	assert.Contains(t, app[metaWorkflowCoverageReason], bad+": workflow parse")
	assert.NotContains(t, app[metaWorkflowCoverageReason], ok)
	assert.Contains(t, inv.Metadata["example-org/old"][metaWorkflowCoverageReason], "archived")
	assert.Contains(t, inv.Metadata["example-org/empty"][metaWorkflowCoverageReason], "no default branch")

	listed = false
	files = map[string]string{ok: files[ok]}
	c = workflowReader(files, map[string]bool{}, &listed)
	inv = c.collectWorkflowVisibility(t.Context(), "base", "token", repos[:1], nil, apps)
	assert.Contains(t, inv.Metadata["example-org/app"][metaWorkflowCoverageReason], "could not be listed")

	listed = true
	c = workflowReader(files, map[string]bool{}, &listed)
	inv = c.collectWorkflowVisibility(t.Context(), "base", "token", repos[:1], nil, apps)
	require.Equal(t, "complete", inv.Metadata["example-org/app"]["workflow_coverage"])
	assert.NotContains(t, inv.Metadata["example-org/app"], metaWorkflowCoverageReason)
}

// Workflow retirement never ran: one unread repository anywhere in the
// installation (every archived one) kept the installation-wide claim from
// being made, so every edit or deletion left a ghost node with open findings.
// A repository's own claim is made when its directory was listed and every
// listed file was parsed or carried from its stored snapshot.
func TestWorkflowRetirement_PerRepositoryClaim(t *testing.T) {
	const ci, release, gone = ".github/workflows/ci.yml", ".github/workflows/release.yml", ".github/workflows/old.yml"
	good := "on: push\njobs:\n  ok:\n    steps: []\n"
	apps := appInventory{ID: "apps", Snapshot: appSnapshot{Coverage: "complete"}}
	app := repo{FullName: "example-org/app", Visibility: "private", DefaultBranch: "main"}
	archived := repo{FullName: "example-org/old", Visibility: "private", DefaultBranch: "main", Archived: true}
	listed := true
	files := map[string]string{ci: good, release: good, gone: good}
	unreadable := map[string]bool{}
	c := workflowReader(files, unreadable, &listed)

	first := c.collectWorkflowVisibility(t.Context(), "base", "token", []repo{app, archived}, nil, apps)
	require.False(t, first.Complete, "the archived repository is never read")
	require.True(t, first.Retirable[app.FullName])
	require.False(t, first.Retirable[archived.FullName])
	for _, a := range first.Assets {
		if a.Type == "github_workflow" {
			assert.Equal(t, app.FullName, a.Region, "a workflow row carries its repository as region")
		}
	}

	var res collect.Result
	markWorkflowsComplete(&res, "123", []repo{app, archived}, false, first)
	scopes := map[string]bool{}
	for _, se := range res.CompletedEnumerations {
		scopes[se.Scope] = true
	}
	assert.True(t, scopes[app.FullName+"/"+repoWorkflowsFamily])
	assert.False(t, scopes[archived.FullName+"/"+repoWorkflowsFamily])
	assert.False(t, scopes["123/github:workflows"], "the installation-wide claim still needs every repository")

	// The file is deleted while another is unreadable: the listing still
	// proves it gone, the unreadable one is carried from the stored snapshot.
	delete(files, gone)
	unreadable[release] = true
	second := c.collectWorkflowVisibility(t.Context(), "base", "token", []repo{app}, first.Metadata, apps)
	require.Equal(t, "unknown", second.Metadata[app.FullName]["workflow_coverage"])
	require.True(t, second.Retirable[app.FullName])
	var paths []string
	for _, w := range second.Snapshots[app.FullName].Workflows {
		paths = append(paths, w.Path)
	}
	assert.ElementsMatch(t, []string{ci, release}, paths, "the unreadable file is carried, the deleted one is not")

	// With no stored snapshot to carry an unreadable file from, its stored
	// row cannot be told from a ghost: nothing is claimed.
	none := c.collectWorkflowVisibility(t.Context(), "base", "token", []repo{app}, nil, apps)
	assert.False(t, none.Retirable[app.FullName])

	// A stored snapshot that does not decode carried nothing either.
	corrupt := map[string]map[string]string{app.FullName: {"workflow_snapshot": "{not json"}}
	assert.False(t, c.collectWorkflowVisibility(t.Context(), "base", "token", []repo{app}, corrupt, apps).Retirable[app.FullName])

	listed = false
	unreadable[release] = false
	unlisted := c.collectWorkflowVisibility(t.Context(), "base", "token", []repo{app}, first.Metadata, apps)
	assert.False(t, unlisted.Retirable[app.FullName], "a directory not listed in full proves nothing gone")
}

// A repository that left a completely listed installation retires its
// workflows too.
func TestMarkDepartedComplete_ClaimsWorkflows(t *testing.T) {
	var res collect.Result
	markDepartedComplete(&res, []string{"example-org/gone"})
	var found bool
	for _, se := range res.CompletedEnumerations {
		found = found || se.Scope == "example-org/gone/"+repoWorkflowsFamily
	}
	assert.True(t, found)
}
