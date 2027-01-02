package checks

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// Workflow lint checks read the lint_* metadata the GitHub collector derives
// from workflow files it already fetches. A workflow with lint_coverage other
// than "complete" has none of those keys and never violates.

// workflowLintListed reports a non-empty JSON list written by the collector.
func workflowLintListed(v string) bool { return v != "" && v != "[]" }

// workflowLintSeverity raises a lint finding one level when the workflow
// exchanges its OIDC token for a GitHub App installation token: code that runs
// in the file, or a change to it, then acts as the App.
func workflowLintSeverity(base finding.Severity) func(asset.Asset) finding.Severity {
	return func(a asset.Asset) finding.Severity {
		if a.Metadata["lint_federated_app_token"] != "true" {
			return base
		}
		switch base {
		case finding.SeverityLow:
			return finding.SeverityMedium
		case finding.SeverityMedium:
			return finding.SeverityHigh
		case finding.SeverityHigh:
			return finding.SeverityCritical
		}
		return base
	}
}

func workflowLintEvidence(key string) func(asset.Asset) map[string]string {
	return func(a asset.Asset) map[string]string {
		evidence := map[string]string{"workflow_path": a.Metadata["workflow_path"], key: a.Metadata[key]}
		for _, field := range []string{"repo", "source_visibility", "source_is_fork"} {
			if value := a.Metadata[field]; value != "" {
				evidence[field] = value
			}
		}
		return evidence
	}
}

var githubWorkflowUnpinnedAction = Check{
	ID:          "github-workflow-unpinned-action",
	Title:       "GitHub workflow uses an unpinned third-party action or container image",
	Description: "A step or reusable-workflow call references a third-party action by a tag or branch, or uses a container image without a SHA-256 digest. Whoever controls that repository can move the ref to new code that then runs in this workflow with its token and secrets. Local actions, same-owner actions and actions/ and github/ actions are not listed. Container images without a SHA-256 digest are listed. Severity is medium, one level higher when the workflow exchanges its OIDC token for a GitHub App token.",
	Remediation: "Pin each listed action to the full 40-character commit SHA of a release, and each container image to a SHA-256 digest. Keep the action version in a trailing comment and let Dependabot or Renovate update the pin.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	SeverityFor: workflowLintSeverity(finding.SeverityMedium),
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_workflow",
	Violates:    func(a asset.Asset) bool { return workflowLintListed(a.Metadata["lint_unpinned_actions"]) },
	EvidenceFor: workflowLintEvidence("lint_unpinned_actions"),
}

var githubWorkflowNoPermissions = Check{
	ID:          "github-workflow-no-permissions",
	Title:       "GitHub workflow does not declare token permissions",
	Description: "Neither the workflow nor every one of its jobs sets a permissions block, so each job gets the repository's default GITHUB_TOKEN rights, which can include write access to contents and packages. Severity is low.",
	Remediation: "Add `permissions: {contents: read}` at the top of the workflow and grant extra scopes only to the jobs that need them.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityLow,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_workflow",
	Violates:    func(a asset.Asset) bool { return a.Metadata["lint_permissions"] == "missing" },
	EvidenceFor: workflowLintEvidence("lint_permissions"),
}

var githubWorkflowWriteAll = Check{
	ID:          "github-workflow-write-all-permissions",
	Title:       "GitHub workflow grants write-all token permissions",
	Description: "The workflow or one of its jobs sets `permissions: write-all`, giving the GITHUB_TOKEN write access to every scope, including ones the job never uses. Severity is medium.",
	Remediation: "Replace `write-all` with the specific scopes the job needs, for example `contents: read` and `pull-requests: write`.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_workflow",
	Violates:    func(a asset.Asset) bool { return a.Metadata["lint_permissions"] == "write_all" },
	EvidenceFor: workflowLintEvidence("lint_permissions"),
}

var githubWorkflowPRTargetCheckout = Check{
	ID:          "github-workflow-pull-request-target-checkout",
	Title:       "GitHub workflow checks out pull request code under pull_request_target",
	Description: "A pull_request_target workflow puts the pull request's head in the workspace. The trigger runs from the default branch with secrets and a write-capable token, so anything that then builds or runs the checked-out code executes attacker-controlled input with those rights. This is a static finding: whether a later step runs the code is not verified. Severity is high, one level higher when the workflow exchanges its OIDC token for a GitHub App token.",
	Remediation: "Run untrusted code in a `pull_request` workflow, which has no secrets for forks, and hand results to a privileged `workflow_run` workflow that does not check out or execute them. If pull_request_target is required, do not check out the head ref.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityHigh,
	SeverityFor: workflowLintSeverity(finding.SeverityHigh),
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_workflow",
	Violates:    func(a asset.Asset) bool { return workflowLintListed(a.Metadata["lint_prt_checkout"]) },
	EvidenceFor: workflowLintEvidence("lint_prt_checkout"),
}

var githubWorkflowExpressionInjection = Check{
	ID:          "github-workflow-expression-injection",
	Title:       "GitHub workflow interpolates attacker-controlled input into a run script",
	Description: "A run step, or an actions/github-script script, interpolates a context an outsider controls, such as an issue or pull request title, body, branch name or commit message, with `${{ }}`. The value is pasted into the shell script before it runs, so a crafted value runs commands in the job. Severity is high, one level higher when the workflow exchanges its OIDC token for a GitHub App token.",
	Remediation: "Pass the value through an environment variable (`env: TITLE: ${{ github.event.pull_request.title }}`) and read `\"$TITLE\"` in the script.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityHigh,
	SeverityFor: workflowLintSeverity(finding.SeverityHigh),
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_workflow",
	Violates:    func(a asset.Asset) bool { return workflowLintListed(a.Metadata["lint_expression_injection"]) },
	EvidenceFor: workflowLintEvidence("lint_expression_injection"),
}

var githubWorkflowRunForkArtifact = Check{
	ID:          "github-workflow-run-fork-artifact",
	Title:       "GitHub workflow_run workflow downloads artifacts of the run that triggered it",
	Description: "A workflow_run workflow downloads an artifact from another run. A pull request from a fork can produce that artifact, so its content is untrusted, while this workflow runs from the default branch with secrets and a write-capable token. Whether the artifact comes from a fork is not verified. Severity is medium, one level higher when the workflow exchanges its OIDC token for a GitHub App token.",
	Remediation: "Treat the artifact as untrusted data: validate it, never execute it or interpolate its content into scripts, and do not give the job secrets it does not need.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	SeverityFor: workflowLintSeverity(finding.SeverityMedium),
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_workflow",
	Violates:    func(a asset.Asset) bool { return workflowLintListed(a.Metadata["lint_fork_artifacts"]) },
	EvidenceFor: workflowLintEvidence("lint_fork_artifacts"),
}

var githubWorkflowSelfHostedPublic = Check{
	ID:          "github-workflow-self-hosted-runner-public-repo",
	Title:       "GitHub workflow in a public repository runs on a self-hosted runner",
	Description: "A job in a public repository targets a self-hosted runner. Anyone can open a pull request or issue that triggers workflows, and a self-hosted runner keeps its state between jobs and sits inside your network, so code from a fork can persist on it or reach internal systems. Repositories whose visibility was not read, and workflows whose runner is an expression, a runner group, a larger runner, a remote reusable-workflow call or any other label this cannot classify as GitHub-hosted, are not evaluated. Severity is high.",
	Remediation: "Use GitHub-hosted runners for public repositories, or restrict the runner group to private repositories and require approval for workflows from outside collaborators.",
	Type:        "exposure",
	Severity:    finding.SeverityHigh,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_workflow",
	// The job list is a JSON value the literal-based probe derivation cannot see;
	// without a probe, an absent list beside a present visibility reads as clean.
	TableProbes: []string{`["job"]`},
	Violates: func(a asset.Asset) bool {
		return a.Metadata["source_visibility"] == "public" && workflowLintListed(a.Metadata["lint_self_hosted_jobs"])
	},
	EvidenceFor: workflowLintEvidence("lint_self_hosted_jobs"),
}
