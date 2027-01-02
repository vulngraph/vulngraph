package checks

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

const (
	hit      = `[{"job":"build","step":0,"evidence":"x"}]`
	noLint   = "[]"
	unpinned = `["acme/deploy@v1"]`
)

// cleanLint is a workflow whose file was read in full and has no lint finding.
func cleanLint(overrides map[string]string) map[string]string {
	md := map[string]string{
		"lint_coverage": "complete", "lint_unpinned_actions": noLint, "lint_permissions": "declared",
		"lint_prt_checkout": noLint, "lint_expression_injection": noLint, "lint_fork_artifacts": noLint,
		"lint_self_hosted_jobs": noLint, "lint_runner_unknown_jobs": noLint, "lint_federated_app_token": "false", "source_visibility": "public",
	}
	for k, v := range overrides {
		md[k] = v
	}
	return md
}

func workflowAsset(md map[string]string) asset.Asset {
	return asset.Asset{ID: "wf", Type: "github_workflow", Provider: asset.ProviderGitHub, Metadata: md}
}

func TestGitHubWorkflowLintChecks(t *testing.T) {
	for _, tc := range []struct {
		check     Check
		violating map[string]string
		severity  finding.Severity
		federated finding.Severity
	}{
		{githubWorkflowUnpinnedAction, map[string]string{"lint_unpinned_actions": unpinned}, finding.SeverityMedium, finding.SeverityHigh},
		{githubWorkflowNoPermissions, map[string]string{"lint_permissions": "missing"}, finding.SeverityLow, finding.SeverityLow},
		{githubWorkflowWriteAll, map[string]string{"lint_permissions": "write_all"}, finding.SeverityMedium, finding.SeverityMedium},
		{githubWorkflowPRTargetCheckout, map[string]string{"lint_prt_checkout": hit}, finding.SeverityHigh, finding.SeverityCritical},
		{githubWorkflowExpressionInjection, map[string]string{"lint_expression_injection": hit}, finding.SeverityHigh, finding.SeverityCritical},
		{githubWorkflowRunForkArtifact, map[string]string{"lint_fork_artifacts": hit}, finding.SeverityMedium, finding.SeverityHigh},
		{githubWorkflowSelfHostedPublic, map[string]string{"lint_self_hosted_jobs": `["build"]`}, finding.SeverityHigh, finding.SeverityHigh},
	} {
		t.Run(tc.check.ID, func(t *testing.T) {
			require.Equal(t, "github_workflow", tc.check.AssetType)
			require.Equal(t, asset.ProviderGitHub, tc.check.Provider)
			a := workflowAsset(cleanLint(tc.violating))
			require.True(t, tc.check.Violates(a))
			require.False(t, tc.check.Violates(workflowAsset(cleanLint(nil))), "an observed clean workflow must not fire")
			require.False(t, tc.check.Violates(workflowAsset(map[string]string{"lint_coverage": "unknown"})), "unknown coverage is not a violation")
			require.False(t, tc.check.Violates(workflowAsset(nil)))

			sev := func(a asset.Asset) finding.Severity {
				if tc.check.SeverityFor == nil {
					return tc.check.Severity
				}
				return tc.check.SeverityFor(a)
			}
			require.Equal(t, tc.severity, sev(a))
			require.Equal(t, tc.federated, sev(workflowAsset(cleanLint(mergeMD(tc.violating, map[string]string{"lint_federated_app_token": "true"})))))
		})
	}
}

func mergeMD(a, b map[string]string) map[string]string {
	out := map[string]string{}
	for _, m := range []map[string]string{a, b} {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

// The self-hosted class needs the repository's visibility, which the collector
// writes only when it read it.
func TestGitHubWorkflowSelfHostedNeedsPublicVisibility(t *testing.T) {
	self := map[string]string{"lint_self_hosted_jobs": `["build"]`}
	for _, tc := range []struct {
		visibility string
		want       bool
	}{{"public", true}, {"private", false}, {"internal", false}} {
		t.Run(tc.visibility, func(t *testing.T) {
			require.Equal(t, tc.want, githubWorkflowSelfHostedPublic.Violates(workflowAsset(cleanLint(mergeMD(self, map[string]string{"source_visibility": tc.visibility})))))
		})
	}
	md := cleanLint(self)
	delete(md, "source_visibility")
	require.False(t, githubWorkflowSelfHostedPublic.Violates(workflowAsset(md)), "unread visibility is not public")
}

// A finding closes only when the check stays evaluable on the compliant state
// the collector writes, and stays open on a workflow whose lint is unknown.
func TestGitHubWorkflowLintClosesOnlyOnObservation(t *testing.T) {
	for _, id := range []string{
		"github-workflow-unpinned-action", "github-workflow-no-permissions", "github-workflow-write-all-permissions",
		"github-workflow-pull-request-target-checkout", "github-workflow-expression-injection",
		"github-workflow-run-fork-artifact", "github-workflow-self-hosted-runner-public-repo",
	} {
		t.Run(id, func(t *testing.T) {
			c, ok := Default().ByID(id)
			require.True(t, ok, "check not registered")
			clean := workflowAsset(cleanLint(nil))
			require.False(t, c.Violates(clean))
			require.True(t, c.Evaluable(clean), "an observed clean workflow must close the finding")
			require.False(t, c.Evaluable(workflowAsset(map[string]string{"lint_coverage": "unknown"})), "unknown lint must not close the finding")
		})
	}
}

func TestGitHubWorkflowLintEvidence(t *testing.T) {
	a := workflowAsset(cleanLint(map[string]string{"lint_unpinned_actions": unpinned, "workflow_path": ".github/workflows/ci.yml"}))
	require.Equal(t, map[string]string{"workflow_path": ".github/workflows/ci.yml", "lint_unpinned_actions": unpinned, "source_visibility": "public"}, githubWorkflowUnpinnedAction.EvidenceFor(a))
}

// A workflow whose runner is an expression, a group or a custom label has no
// lint_self_hosted_jobs key: the check neither fires nor closes an open finding.
func TestGitHubWorkflowSelfHostedUnknownRunnerIsNotEvaluable(t *testing.T) {
	md := cleanLint(map[string]string{"lint_runner_unknown_jobs": `["build"]`})
	delete(md, "lint_self_hosted_jobs")
	a := workflowAsset(md)
	c, ok := Default().ByID("github-workflow-self-hosted-runner-public-repo")
	require.True(t, ok)
	require.False(t, c.Violates(a))
	require.False(t, c.Evaluable(a), "an unknown runner must not close an open finding")
}

func TestWorkflowEvidenceCarriesParentAndVisibility(t *testing.T) {
	a := workflowAsset(cleanLint(map[string]string{"repo": "example/repo", "source_visibility": "public", "source_is_fork": "true", "workflow_path": ".github/workflows/test.yml"}))
	e := githubWorkflowNoPermissions.EvidenceFor(a)
	require.Equal(t, "example/repo", e["repo"])
	require.Equal(t, "public", e["source_visibility"])
	require.Equal(t, "true", e["source_is_fork"])
}
