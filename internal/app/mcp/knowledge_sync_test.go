package mcp

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/note"
)

const syncedContextFile = "version: 1\nrunbook: https://wiki.example.com/infra\nrules:\n  - \"Open a PR against this repo, never the console\"\ndeploys:\n  - account: '111'\n"

// sync reads acme/infra's context file as the sync job does.
func (s *scenario) sync(file string, audience ...string) {
	s.t.Helper()
	parsed := note.ParseContextFile("acme/infra", file)
	require.Empty(s.t, parsed.Reason)
	if len(audience) > 0 {
		for i := range parsed.Claims {
			parsed.Claims[i].Audience = audience
		}
	}
	_, err := s.svc.ApplyRepoContext(context.Background(), note.RepoContext{Repo: "acme/infra", Name: "acme/infra", RepoID: "node-1", State: note.ContextPresent, SHA: "blob1", Claims: parsed.Claims})
	require.NoError(s.t, err)
}

func TestSyncedKnowledgeScenarios(t *testing.T) {
	cases := []struct {
		name string
		run  func(t *testing.T, s *scenario)
	}{
		{"the repo that declares the asset gives its facts as answers, and its account claim as a lead", func(t *testing.T, s *scenario) {
			s.sync(syncedContextFile)
			text, k := s.context(viewerCtx())
			v := view(k)
			require.ElementsMatch(t, []string{"runbook:answer", "ground_rule:answer", "deploys_from:lead"}, v.uses())
			require.Contains(t, text, `"origin":"sync:github"`)
			require.Contains(t, text, `"anchor":"blob1"`)
			require.NotContains(t, text, "repo_claims_unknown")
		}},
		{"a repo that does not declare the asset is not read", func(t *testing.T, s *scenario) {
			s.sync(syncedContextFile)
			s.graph.noRepos = true
			text, k := s.context(viewerCtx())
			require.ElementsMatch(t, []string{"deploys_from:lead"}, view(k).uses(), "only the account's claim, which names the account")
			require.NotContains(t, text, "Open a PR")
		}},
		{"a fix location that cannot be read says the repos' claims are unknown", func(t *testing.T, s *scenario) {
			s.sync(syncedContextFile)
			s.graph.fixError = errors.New("clickhouse down")
			_, k := s.context(viewerCtx())
			require.Equal(t, true, k["repo_claims_unknown"])
			require.NotContains(t, view(k).uses(), "runbook:answer")
		}},
		{"the account claim becomes an answer when the rollup shows the repo leading the account", func(t *testing.T, s *scenario) {
			s.sync(syncedContextFile)
			s.recheck()
			_, k := s.context(viewerCtx())
			require.Contains(t, view(k).uses(), "deploys_from:answer")
		}},
		{"a rollup that shows another repo leaves it a lead", func(t *testing.T, s *scenario) {
			s.sync(syncedContextFile)
			s.graph.repo = "acme/other"
			s.recheck()
			_, k := s.context(viewerCtx())
			require.Contains(t, view(k).uses(), "deploys_from:lead")
		}},
		{"a scoped caller gets none of the repo's claims without an audience, and no fix_location", func(t *testing.T, s *scenario) {
			s.sync(syncedContextFile)
			text, k := s.context(scopedTo("111"))
			require.Nil(t, k)
			require.NotContains(t, text, "Open a PR")
			require.NotContains(t, text, "acme/infra")
		}},
		{"a scoped caller gets the account's lead when the file names its audience, never the repo's claims in the asset block", func(t *testing.T, s *scenario) {
			s.sync(syncedContextFile, "111")
			text, k := s.context(scopedTo("111"))
			require.Equal(t, []string{"deploys_from:lead"}, view(k).uses())
			require.NotContains(t, text, "Open a PR")
		}},
		{"search_knowledge finds the repo's claims for an unlimited caller", func(t *testing.T, s *scenario) {
			s.sync(syncedContextFile)
			_, doc := s.search(viewerCtx(), `{"subject_kind":"repo","subject_id":"acme/infra"}`)
			require.ElementsMatch(t, []string{"runbook:answer", "ground_rule:answer"}, relations(doc))
		}},
		{"search_knowledge hides them from a scoped caller unless the file names its audience", func(t *testing.T, s *scenario) {
			s.sync(syncedContextFile)
			_, doc := s.search(scopedTo("111"), `{"text":"infra"}`)
			require.Empty(t, relations(doc))

			s.sync(syncedContextFile, "*")
			_, doc = s.search(scopedTo("111"), `{"subject_kind":"repo"}`)
			require.ElementsMatch(t, []string{"runbook:answer", "ground_rule:answer"}, relations(doc))
		}},
		{"an unreadable file is withheld from the block and search, and says so", func(t *testing.T, s *scenario) {
			s.sync(syncedContextFile)
			_, err := s.svc.ApplyRepoContext(context.Background(), note.RepoContext{Repo: "acme/infra", State: note.ContextUnread})
			require.NoError(t, err)
			text, k := s.context(viewerCtx())
			require.NotContains(t, text, "Open a PR")
			require.Equal(t, true, k["withheld_known"])
			_, doc := s.search(viewerCtx(), `{"subject_kind":"repo","subject_id":"acme/infra"}`)
			require.Empty(t, relations(doc))
		}},
		{"a deleted file leaves no trace", func(t *testing.T, s *scenario) {
			s.sync(syncedContextFile)
			_, err := s.svc.ApplyRepoContext(context.Background(), note.RepoContext{Repo: "acme/infra", State: note.ContextAbsent})
			require.NoError(t, err)
			text, k := s.context(viewerCtx())
			require.Nil(t, k)
			require.NotContains(t, text, "Open a PR")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { tc.run(t, newScenario(t)) })
	}
}
