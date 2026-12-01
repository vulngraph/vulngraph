package github

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// The sandbox corpus (testdata/sandbox) is one known case per repository. The
// same files seed a throwaway GitHub organisation, so what is pinned here is
// what a live sync of that organisation must report.
func TestSandboxCorpus(t *testing.T) {
	const root = "testdata/sandbox"
	for _, tc := range []struct {
		repo       string
		visibility string
		check      string // "" means nothing is reported
		severity   finding.Severity
		coverage   string
	}{
		{"pwn-classic", "public", keyCheck, finding.SeverityHigh, "complete"},
		{"pr-plain", "public", "", "", "complete"},
		{"guarded", "public", "", "", "complete"},
		{"guard-wrong-step", "public", keyCheck, finding.SeverityHigh, "complete"},
		{"safe-then-unsafe", "public", keyCheck, finding.SeverityHigh, "complete"},
		{"comment-injection", "public", keyCheck, finding.SeverityHigh, "complete"},
		{"comment-env", "public", "", "", "complete"},
		{"oidc-granted", "public", awsCheck, finding.SeverityHigh, "complete"},
		{"oidc-not-granted", "public", "", "", "complete"},
		{"private-target", "private", keyCheck, finding.SeverityMedium, "complete"},
		{"broken-file", "public", keyCheck, finding.SeverityHigh, "unknown"},
	} {
		t.Run(tc.repo, func(t *testing.T) {
			dir := filepath.Join(root, tc.repo, ".github", "workflows")
			entries, err := os.ReadDir(dir)
			require.NoError(t, err)
			files := map[string]string{}
			var paths []string
			for _, e := range entries {
				body, err := os.ReadFile(filepath.Join(dir, e.Name()))
				require.NoError(t, err)
				path := ".github/workflows/" + e.Name()
				files[path] = string(body)
				paths = append(paths, path)
			}
			sort.Strings(paths)

			c := New()
			c.workflowTree = func(context.Context, string, string, repo) ([]string, bool) { return paths, true }
			c.workflowFile = func(_ context.Context, _, _ string, _ repo, path string) (string, bool) {
				return files[path], true
			}
			name := "sandbox/" + tc.repo
			repos := []repo{{FullName: name, Visibility: tc.visibility, DefaultBranch: "main"}}
			inventory := c.collectWorkflowVisibility(t.Context(), "base", "token", repos, nil,
				appInventory{ID: "apps", Snapshot: appSnapshot{Coverage: "complete"}})

			require.Equal(t, tc.coverage, inventory.Metadata[name]["workflow_coverage"])
			if tc.check == "" {
				require.Empty(t, inventory.Findings)
				return
			}
			require.Len(t, inventory.Findings, 1)
			got := inventory.Findings[0]
			require.Equal(t, tc.check, got.CheckID)
			require.Equal(t, tc.severity, got.Severity)
			require.Equal(t, tc.coverage, got.Metadata["workflow_coverage"])
		})
	}
}
