package github

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/collect/iac"
)

func TestWorkflowPartialReadPreservesSnapshotAndUnknownEdges(t *testing.T) {
	source := `on: pull_request_target
jobs:
  build:
    steps:
      - run: echo "${{ github.event.comment.body }}"
      - uses: actions/create-github-app-token@v3
        with:
          app-id: 123
          owner: org
          private-key: ${{ secrets.KEY }}
`
	denied, empty, truncated := false, false, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if denied {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path == "/repos/org/public/git/trees/main" {
			if empty {
				_, _ = w.Write([]byte(`{"tree":[],"truncated":false}`))
				return
			}
			_, _ = w.Write([]byte(jsonString(map[string]any{"tree": []map[string]string{{"path": ".github/workflows/ci.yml", "type": "blob"}}, "truncated": truncated})))
			return
		}
		_, _ = w.Write([]byte(jsonString(map[string]any{"encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte(source)), "size": len(source)})))
	}))
	defer srv.Close()
	c := New()
	c.client = srv.Client()
	repos := []repo{{FullName: "org/public", Visibility: "public", DefaultBranch: "main"}}
	app := appInventory{Snapshot: appSnapshot{Coverage: "complete", Installations: []appInstallation{observedInstallation(1, 123, "org", "org/public", "org/private")}}}
	first := c.collectWorkflowVisibility(context.Background(), srv.URL, "token", repos, nil, app)
	require.True(t, first.Complete)
	require.Len(t, first.Assets, 2)
	denied = true
	failed := c.collectWorkflowVisibility(context.Background(), srv.URL, "token", repos, first.Metadata, app)
	require.False(t, failed.Complete)
	require.Len(t, failed.Assets, 2)
	require.Empty(t, failed.Findings)
	found := false
	for _, e := range failed.Edges {
		if e.EdgeType == "github_token_grant" {
			found = true
			require.Equal(t, "unknown", e.Properties["coverage"])
		}
	}
	require.True(t, found, "retain previously declared grant with unknown current coverage")
	denied = false
	truncated = true
	incomplete := c.collectWorkflowVisibility(context.Background(), srv.URL, "token", repos, first.Metadata, app)
	require.False(t, incomplete.Complete)
	require.Len(t, incomplete.Assets, 2)
	truncated = false
	empty = true
	removed := c.collectWorkflowVisibility(context.Background(), srv.URL, "token", repos, first.Metadata, app)
	require.True(t, removed.Complete)
	require.Empty(t, removed.Assets)
}

func TestTokenVersionChangesWithGrantAndNotCoverage(t *testing.T) {
	r := []repo{{FullName: "org/public"}, {FullName: "org/private"}}
	i := observedInstallation(1, 123, "org", "org/public", "org/private")
	token := iac.WorkflowToken{AppID: "123", Owner: "org", Scope: "selected", Repositories: []string{"private"}}
	id := func(i appInstallation) string {
		return tokenScopeID("workflow", token, newAppScopeIndex(appSnapshot{Installations: []appInstallation{i}}, r))
	}
	first := id(i)
	i.Coverage = "unknown"
	i.Membership = "unknown"
	require.Equal(t, first, id(i))
	i.Members = []string{"org/public"}
	require.NotEqual(t, first, id(i))
	i.Members = []string{"org/public", "org/private"}
	i.Permissions = map[string]string{"contents": "read"}
	require.NotEqual(t, first, id(i))
}

func TestKnownSafeChangesClosePotentialFindingButUnknownDoesNot(t *testing.T) {
	repos := []repo{{FullName: "org/public", Visibility: "public"}, {FullName: "org/private", Visibility: "private"}}
	token := iac.WorkflowToken{Federated: true, AppID: "123", Owner: "org", Job: "build", Scope: "installation", PublicInput: true, UntrustedExecution: true}
	workflow := iac.WorkflowSupplyChain{Path: "ci.yml", Tokens: []iac.WorkflowToken{token}}
	snapshot := workflowSnapshot{Coverage: "complete", Workflows: []iac.WorkflowSupplyChain{workflow}}
	apps := appInventory{ID: "snapshot", Snapshot: appSnapshot{Coverage: "complete", Installations: []appInstallation{observedInstallation(1, 123, "org", "org/public", "org/private")}}}
	prior := map[string]map[string]string{"org/public": {"workflow_snapshot": jsonString(snapshot)}, "snapshot": {"snapshot": jsonString(apps.Snapshot)}}
	current := workflowInventory{Metadata: map[string]map[string]string{"org/public": {"workflow_snapshot": jsonString(snapshot)}}}
	apps.Snapshot.Coverage = "unknown"
	apps.Snapshot.Installations[0].Coverage = "unknown"
	require.Empty(t, workflowClosures("base", repos, prior, current, apps))
	snapshot.Workflows[0].Tokens[0].Condition = "disabled"
	current.Metadata["org/public"]["workflow_snapshot"] = jsonString(snapshot)
	closed := workflowClosures("base", repos, prior, current, apps)
	require.Len(t, closed, 1)
	require.Equal(t, "supply_chain", closed[0].Source)
	snapshot.Workflows[0].Tokens[0].Condition = ""
	current.Metadata["org/public"]["workflow_snapshot"] = jsonString(snapshot)
	apps.Snapshot.Coverage = "complete"
	apps.Snapshot.Installations = nil
	require.Len(t, workflowClosures("base", repos, prior, current, apps), 1, "authoritative installation removal")
}

func TestUnreadableWorkflowFileDoesNotSilenceTheOthers(t *testing.T) {
	const danger, bad = ".github/workflows/danger.yml", ".github/workflows/bad.yml"
	files := map[string]string{
		danger: workflowYAML("on: pull_request_target\n", "", headCheckoutStep, runStep, appKeyStep),
		bad:    "jobs: [invalid",
	}
	unreadable := map[string]bool{}
	c := New()
	c.workflowTree = func(context.Context, string, string, repo) ([]string, bool) { return []string{bad, danger}, true }
	c.workflowFile = func(_ context.Context, _, _ string, _ repo, path string) (string, bool) {
		return files[path], !unreadable[path]
	}
	repos := []repo{{FullName: "org/public", Visibility: "public", DefaultBranch: "main"}}
	apps := appInventory{ID: "apps", Snapshot: appSnapshot{Coverage: "complete"}}
	read := func(prior map[string]map[string]string) (workflowInventory, []string) {
		inventory := c.collectWorkflowVisibility(t.Context(), "base", "token", repos, prior, apps)
		var closed []string
		for _, closure := range workflowClosures("base", repos, prior, inventory, apps) {
			closed = append(closed, closure.ID)
		}
		return inventory, closed
	}

	first, closed := read(nil)
	require.False(t, first.Complete)
	require.Equal(t, "unknown", first.Metadata["org/public"]["workflow_coverage"])
	require.Len(t, first.Findings, 1)
	require.Equal(t, keyCheck, first.Findings[0].CheckID)
	require.Equal(t, "unknown", first.Findings[0].Metadata["workflow_coverage"])
	require.Empty(t, closed)
	id := first.Findings[0].ID

	second, closed := read(first.Metadata)
	require.False(t, second.Complete)
	require.Len(t, second.Findings, 1)
	require.Equal(t, id, second.Findings[0].ID, "the same file yields the same finding on every read")
	require.Empty(t, closed)

	unreadable[danger] = true
	third, closed := read(second.Metadata)
	require.False(t, third.Complete)
	require.Empty(t, third.Findings, "a workflow carried over from an earlier snapshot is not re-reported")
	require.Empty(t, closed, "and an incomplete read resolves nothing")
	require.Contains(t, third.Metadata["org/public"]["workflow_snapshot"], danger)

	unreadable[danger] = false
	files[bad] = "on: push\njobs:\n  ok:\n    steps: []\n"
	fourth, closed := read(third.Metadata)
	require.True(t, fourth.Complete)
	require.Len(t, fourth.Findings, 1)
	require.Equal(t, id, fourth.Findings[0].ID, "a complete read reports the path under the same ID")
	require.NotContains(t, closed, id)

	files[danger] = workflowYAML("on: pull_request_target\n", "", baseCheckoutStep, runStep, appKeyStep)
	fixed, closed := read(fourth.Metadata)
	require.True(t, fixed.Complete)
	require.Empty(t, fixed.Findings)
	require.Contains(t, closed, id)
}

func TestIncompleteWorkflowReadStillResolvesPrivateAccessFromAParsedFile(t *testing.T) {
	repos := []repo{{FullName: "org/public", Visibility: "public"}, {FullName: "org/private", Visibility: "private"}}
	idx := newAppScopeIndex(appSnapshot{Installations: []appInstallation{observedInstallation(1, 123, "org", "org/public", "org/private")}}, repos)
	token := iac.WorkflowToken{Federated: true, Job: "build", AppID: "123", Owner: "org", Scope: "installation", PublicInput: true, UntrustedExecution: true}
	workflow := iac.WorkflowSupplyChain{Path: "ci.yml", Tokens: []iac.WorkflowToken{token}}
	for _, tc := range []struct {
		name     string
		snapshot workflowSnapshot
		want     int
	}{
		{"complete read", workflowSnapshot{Coverage: "complete", Workflows: []iac.WorkflowSupplyChain{workflow}}, 1},
		{"parsed by an incomplete read", workflowSnapshot{Coverage: "unknown", Workflows: []iac.WorkflowSupplyChain{workflow}, parsed: map[string]bool{"ci.yml": true}}, 1},
		{"carried over by an incomplete read", workflowSnapshot{Coverage: "unknown", Workflows: []iac.WorkflowSupplyChain{workflow}}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assets, edges, findings := projectWorkflowVisibility("base", repos[0], tc.snapshot, idx)
			require.Len(t, findings, tc.want)
			for _, f := range findings {
				require.Equal(t, "github-app-public-input-private-access", f.CheckID)
			}
			if tc.snapshot.Coverage != "complete" {
				require.Equal(t, "unknown", assets[1].Metadata["resolution"], "the token scope asset keeps the repository's coverage")
				for _, e := range edges {
					require.Equal(t, "unknown", e.Properties["coverage"])
				}
			}
		})
	}
}
