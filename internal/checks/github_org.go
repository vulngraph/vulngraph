package checks

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// Organization and fine-grained token checks. They read the keys the GitHub
// collector writes on github_org and github_pat assets (orgposture.go,
// pat_inventory.go), each only for a field GitHub returned with a known value.
// All of them need optional organization permissions an owner approves; until
// then the keys are absent, which is unknown: nothing fires and nothing closes.

var githubOrg2FANotRequired = Check{
	ID:          "github-org-2fa-not-required",
	Title:       "GitHub organization does not require two-factor authentication",
	Description: "The organization does not require its members to use two-factor authentication, so a stolen or reused password is enough to reach its repositories. GitHub reports this setting to owners only: an organization whose setting was not returned is not evaluated. Needs the optional organization Administration: read permission. Severity is high.",
	Remediation: "Console only: Organization settings > Authentication security > Require two-factor authentication for everyone in your organization. GitHub offers no API to change it. Before enabling it, check which members have no two-factor authentication (Organization > People, filter by 2FA) so you know who is affected.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityHigh,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_org",
	Violates:    func(a asset.Asset) bool { return a.Metadata["two_factor_required"] == "false" },
}

var githubOrgDefaultPermissionWrite = Check{
	ID:          "github-org-default-permission-write",
	Title:       "GitHub organization gives every member write or admin on every repository",
	Description: "The organization's base permission is write or admin, so every member can push to every repository, whatever team they belong to. Read or none leaves access to be granted per team. An organization whose setting was not returned is not evaluated. Needs the optional organization Administration: read permission. Severity is medium.",
	Remediation: "Console: Organization settings > Member privileges > Base permissions, choose Read or No permission, then grant write through teams. CLI, as an organization owner: `gh api -X PATCH orgs/ORG -f default_repository_permission=read`.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_org",
	Violates: func(a asset.Asset) bool {
		return a.Metadata["default_repo_permission"] == "write" || a.Metadata["default_repo_permission"] == "admin"
	},
}

var githubOrgActionsAllowAll = Check{
	ID:          "github-org-actions-allow-all",
	Title:       "GitHub organization lets workflows run any action from any source",
	Description: "The organization's Actions policy allows all actions and reusable workflows, including those from any public repository, so a workflow can pull in code from an author the organization has never reviewed. An organization with Actions disabled for every repository, or whose policy was not returned, is not evaluated. Needs the optional organization Administration: read permission. Severity is low.",
	Remediation: "Console: Organization settings > Actions > General > Policies, choose Allow enterprise, and select non-enterprise, actions and reusable workflows (or Allow OWNER, and select non-OWNER, actions and reusable workflows) and list the allowed actions. CLI: read the current setting with `gh api orgs/ORG/actions/permissions`, then `gh api -X PUT orgs/ORG/actions/permissions -f enabled_repositories=CURRENT_VALUE -f allowed_actions=selected` and set the list with `gh api -X PUT orgs/ORG/actions/permissions/selected-actions`.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityLow,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_org",
	Violates:    func(a asset.Asset) bool { return a.Metadata["allowed_actions"] == "all" },
}

var githubOrgDefaultTokenWrite = Check{
	ID:          "github-org-default-token-write",
	Title:       "GitHub organization gives workflow tokens write access by default",
	Description: "The organization's default GITHUB_TOKEN permission is read and write, so any workflow that does not declare its own permissions can push code and change releases and packages. Read-only by default makes each workflow ask for what it needs. A repository or workflow can still override the default. An organization whose setting was not returned is not evaluated. Needs the optional organization Administration: read permission. Severity is medium.",
	Remediation: "Console: Organization settings > Actions > General > Workflow permissions, choose Read repository contents and packages permissions. CLI: read the current settings with `gh api orgs/ORG/actions/permissions/workflow`, then `gh api -X PUT orgs/ORG/actions/permissions/workflow -f default_workflow_permissions=read -F can_approve_pull_request_reviews=CURRENT_VALUE`, sending both fields so the one you are not changing keeps its value.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_org",
	Violates:    func(a asset.Asset) bool { return a.Metadata["default_workflow_permissions"] == "write" },
}

var githubOrgActionsCanApprovePRs = Check{
	ID:          "github-org-actions-can-approve-prs",
	Title:       "GitHub organization lets Actions approve pull requests",
	Description: "The organization allows GitHub Actions to create and approve pull requests. A workflow can then supply the approving review a branch rule asks for, so the review no longer comes from a second person. An organization whose setting was not returned is not evaluated. Needs the optional organization Administration: read permission. Severity is medium.",
	Remediation: "Console: Organization settings > Actions > General > Workflow permissions, untick Allow GitHub Actions to create and approve pull requests. CLI: read the current settings with `gh api orgs/ORG/actions/permissions/workflow`, then `gh api -X PUT orgs/ORG/actions/permissions/workflow -f default_workflow_permissions=CURRENT_VALUE -F can_approve_pull_request_reviews=false`, sending both fields so the one you are not changing keeps its value.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_org",
	Violates:    func(a asset.Asset) bool { return a.Metadata["can_approve_prs"] == "true" },
}

var githubOrgSecretBroadVisibility = Check{
	ID:          "github-org-secret-broad-visibility",
	Title:       "GitHub organization Actions secret is available to every repository",
	Description: "An organization Actions secret is shared with all repositories, public ones included, so anyone who can add a workflow to any repository can read it. Secrets shared with selected repositories or with all private repositories are not judged here. Only secret names and timestamps are read, never values. Evaluated only when the secret list was read to its end. Needs the optional organization Secrets: read permission. Severity is medium.",
	Remediation: "Console: Organization settings > Secrets and variables > Actions > the secret > Repository access, choose Selected repositories and pick the ones that need it. CLI: `gh secret set NAME --org ORG --visibility selected --repos REPO1,REPO2`, which sets the value again, so supply it.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_org",
	Violates:    func(a asset.Asset) bool { return a.Metadata["secrets_broad_visibility"] == "true" },
}

var githubOrgSecretStale = Check{
	ID:          "github-org-secret-stale",
	Title:       "GitHub organization Actions secret has not been updated in a year",
	Description: "An organization Actions secret was last updated more than 365 days ago. A credential that is never rotated keeps working for whoever copied it once. Only secret names and timestamps are read, never values. The secret list must have been read to its end; it is judged clean only when every timestamp was understood. Needs the optional organization Secrets: read permission. Severity is low.",
	Remediation: "Rotate the credential at its source, then set the new value: Organization settings > Secrets and variables > Actions > the secret > Update, or `gh secret set NAME --org ORG`, which prompts for the value and keeps the secret's repository access.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityLow,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_org",
	Violates:    func(a asset.Asset) bool { return a.Metadata["secrets_stale"] == "true" },
}

var githubPATNoExpiry = Check{
	ID:          "github-pat-no-expiry",
	Title:       "Fine-grained personal access token has no expiration",
	Description: "A fine-grained personal access token approved for the organization never expires, so a copy that leaks stays usable until someone revokes it. An expired token has no gap: it is judged clean and an open finding closes. Classic personal access tokens cannot be listed and are not covered. Needs the optional organization Personal access tokens: read permission. Severity is medium.",
	Remediation: "Ask the token's owner to replace it with one that expires, then revoke the old one: Organization settings > Personal access tokens > Active tokens > select the token > Revoke. GitHub's REST endpoint for revoking a token (`POST orgs/ORG/personal-access-tokens/PAT_ID`) is usable only by a GitHub App holding Personal access tokens: write, which Vulngraph never has, so use the console.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_pat",
	Violates:    func(a asset.Asset) bool { return a.Metadata["no_expiry"] == "true" },
}

var githubPATAllRepos = Check{
	ID:          "github-pat-all-repos",
	Title:       "Fine-grained personal access token reaches every repository",
	Description: "A fine-grained personal access token approved for the organization is scoped to all repositories its owner can reach, present and future, rather than to a chosen few. Anyone who obtains it reaches all of them. An expired token has no gap: it is judged clean and an open finding closes. Needs the optional organization Personal access tokens: read permission. Severity is medium.",
	Remediation: "Ask the token's owner to create a token scoped to the repositories it needs (Only select repositories), then revoke this one: Organization settings > Personal access tokens > Active tokens > select the token > Revoke. GitHub's REST endpoint for revoking a token (`POST orgs/ORG/personal-access-tokens/PAT_ID`) is usable only by a GitHub App holding Personal access tokens: write, which Vulngraph never has, so use the console.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_pat",
	Violates:    func(a asset.Asset) bool { return a.Metadata["all_repos"] == "true" },
}

var githubPATAdminScope = Check{
	ID:          "github-pat-admin-scope",
	Title:       "Fine-grained personal access token can change code, settings or secrets",
	Description: "A fine-grained personal access token approved for the organization holds write access to administration, workflows, Actions, Dependabot or Codespaces secrets, environments, repository hooks, contents, or the organization's administration, secrets, Dependabot secrets, personal access tokens, self-hosted runners, members or hooks. Anyone who obtains it can push code, change settings, edit workflow files, replace secrets or change membership. An expired token has no gap: it is judged clean and an open finding closes. Needs the optional organization Personal access tokens: read permission. Severity is high.",
	Remediation: "Ask the token's owner to create a token with read access or only the write permissions it needs, then revoke this one: Organization settings > Personal access tokens > Active tokens > select the token > Revoke. GitHub's REST endpoint for revoking a token (`POST orgs/ORG/personal-access-tokens/PAT_ID`) is usable only by a GitHub App holding Personal access tokens: write, which Vulngraph never has, so use the console.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityHigh,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_pat",
	Violates:    func(a asset.Asset) bool { return a.Metadata["admin_scope"] == "true" },
}

var githubPATStale = Check{
	ID:          "github-pat-stale",
	Title:       "Fine-grained personal access token has not been used in 90 days",
	Description: "A fine-grained personal access token approved for the organization was last used more than 90 days ago, or was never used and was approved more than 90 days ago. An unused credential is access nobody is watching. GitHub reports last use with some delay. An expired token has no gap: it is judged clean and an open finding closes. Needs the optional organization Personal access tokens: read permission. Severity is low.",
	Remediation: "Confirm with the token's owner that it is no longer needed, then revoke it: Organization settings > Personal access tokens > Active tokens > select the token > Revoke. GitHub's REST endpoint for revoking a token (`POST orgs/ORG/personal-access-tokens/PAT_ID`) is usable only by a GitHub App holding Personal access tokens: write, which Vulngraph never has, so use the console.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityLow,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_pat",
	Violates:    func(a asset.Asset) bool { return a.Metadata["stale"] == "true" },
}
