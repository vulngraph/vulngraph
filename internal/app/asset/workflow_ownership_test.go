package asset

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWorkflowOwnerUsesParentCodeowners(t *testing.T) {
	repo := Asset{ID: "example/project", Type: "github_repo", Metadata: map[string]string{MetaCodeowners: "* @example/default\n/.github/workflows/ @example/ci\n"}}
	fr := newFakeRepo()
	fr.assets[repo.ID] = repo
	for _, typ := range []string{"github_workflow", "github_app_token_scope"} {
		a := Asset{ID: "id", Type: typ, Metadata: map[string]string{"repo": repo.ID, "workflow_path": ".github/workflows/test.yml"}}
		o, err := NewService(fr).ResolveOwner(t.Context(), a, nil)
		require.NoError(t, err)
		require.Equal(t, "ci", o.Team)
		a.Tags = map[string]string{"owner": "explicit"}
		o, err = NewService(fr).ResolveOwner(t.Context(), a, nil)
		require.NoError(t, err)
		require.Equal(t, "explicit", o.Team)
	}
}

func TestResolveOwnersWorkflowUsesParentCodeowners(t *testing.T) {
	repo := Asset{ID: "example/project", Type: "github_repo", Metadata: map[string]string{MetaCodeowners: "/.github/workflows/ @example/ci\n"}}
	fr := newFakeRepo()
	fr.assets[repo.ID] = repo
	assets := []Asset{
		{ID: "workflow", Type: "github_workflow", Metadata: map[string]string{"repo": repo.ID, "workflow_path": ".github/workflows/test.yml"}},
		{ID: "token", Type: "github_app_token_scope", Metadata: map[string]string{"repo": repo.ID, "workflow_path": ".github/workflows/test.yml"}},
	}
	owners, err := NewService(fr).ResolveOwners(t.Context(), assets, nil)
	require.NoError(t, err)
	require.Equal(t, "ci", owners["workflow"].Team)
	require.Equal(t, "ci", owners["token"].Team)
}
