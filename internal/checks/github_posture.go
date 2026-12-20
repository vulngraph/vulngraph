package checks

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// Each check reads one key the GitHub collector derives from what it observed
// (branchposture.go, appposture.go): "true" is the gap, "false" its absence.
// The key is omitted when the reads do not settle the question, so an unknown
// never fires a check and, absent, never closes a finding.

var githubRepoNoRequiredReview = Check{
	ID:          "github-repo-no-required-review",
	Title:       "GitHub repository default branch does not require an approving review",
	Description: "Neither a branch protection rule nor an active ruleset requires an approving pull request review on the default branch, so a change can merge with no second person reading it. A repository whose rules could not be read is not judged, and an archived repository does not fire. A repository whose active pull-request ruleset has bypass actors is evaluated but clean here: github-repo-ruleset-bypass-actors reports it. Severity is medium.",
	Remediation: "Console: Settings > Rules > Rulesets > New branch ruleset, target the default branch, enable Require a pull request before merging with at least 1 required approval, and leave the bypass list empty. For many repositories use an organization ruleset (Organization Settings > Repository > Rules). CLI: `gh api -X POST repos/ORG/REPO/rulesets --input ruleset.json` (or `orgs/ORG/rulesets`) with a `pull_request` rule of `required_approving_review_count` 1 and `enforcement` `active`.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_repo",
	Violates: func(a asset.Asset) bool {
		return a.Metadata["archived"] != "true" && a.Metadata["review_missing"] == "true"
	},
}

var githubRepoAdminsBypassReview = Check{
	ID:          "github-repo-admins-bypass-review",
	Title:       "GitHub repository review rule does not apply to administrators",
	Description: "The default branch requires an approving review only through its classic branch protection rule, and that rule does not enforce it on administrators, so any repository admin can merge without one. Only repositories whose review requirement comes from a classic rule alone are evaluated; a ruleset that also requires it binds administrators. Severity is low.",
	Remediation: "Console: Settings > Branches > edit the branch protection rule and tick Do not allow bypassing the above settings. CLI: `gh api -X POST repos/ORG/REPO/branches/BRANCH/protection/enforce_admins`.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityLow,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_repo",
	Violates: func(a asset.Asset) bool {
		return a.Metadata["archived"] != "true" && a.Metadata["review_admins_exempt"] == "true"
	},
}

var githubRepoStaleReviewsNotDismissed = Check{
	ID:          "github-repo-stale-reviews-not-dismissed",
	Title:       "GitHub repository keeps approvals after new commits are pushed",
	Description: "The default branch requires an approving review but does not dismiss approvals when new commits are pushed, so code added after the approval merges without being reviewed. Severity is low.",
	Remediation: "Console: Settings > Branches (or the ruleset) > enable Dismiss stale pull request approvals when new commits are pushed. CLI: `gh api -X PATCH repos/ORG/REPO/branches/BRANCH/protection/required_pull_request_reviews -F dismiss_stale_reviews=true`.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityLow,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_repo",
	Violates: func(a asset.Asset) bool {
		return a.Metadata["archived"] != "true" && a.Metadata["review_stale_kept"] == "true"
	},
}

var githubRepoForcePushAllowed = Check{
	ID:          "github-repo-force-push-allowed",
	Title:       "GitHub repository default branch allows force pushes",
	Description: "Nothing blocks force pushes to the default branch: no active ruleset has a non-fast-forward rule, and the classic branch protection rule is absent or allows them. A force push can rewrite history and erase the record of a change. Evaluated only when the rule list was read to its end. Severity is medium.",
	Remediation: "Console: Settings > Rules > Rulesets > New branch ruleset, target the default branch and enable Block force pushes (an organization ruleset under Organization Settings > Repository > Rules covers many repositories). For a classic rule, untick Allow force pushes. CLI: `gh api -X POST repos/ORG/REPO/rulesets --input ruleset.json` (or `orgs/ORG/rulesets`) with a `non_fast_forward` rule and `enforcement` `active`; to change a classic rule instead, `gh api repos/ORG/REPO/branches/BRANCH/protection` to read it, then PUT the full body back with `allow_force_pushes` false, because a partial PUT replaces the whole rule.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_repo",
	Violates: func(a asset.Asset) bool {
		return a.Metadata["archived"] != "true" && a.Metadata["force_push_allowed"] == "true"
	},
}

var githubRepoRulesetBypassActors = Check{
	ID:          "github-repo-ruleset-bypass-actors",
	Title:       "GitHub repository ruleset lets actors bypass its rules",
	Description: "An active ruleset on the default branch has bypass actors, who can merge or push around its rules. The branch counts as protected, but bypassable: the listed roles, teams or Apps are not held to the rules. Severity is low.",
	Remediation: "Console: Settings > Rules > Rulesets > open the ruleset and remove entries from Bypass list that do not need it, or set them to For pull requests only. CLI: `gh api repos/ORG/REPO/rulesets` to list the rulesets, then `gh api -X PUT repos/ORG/REPO/rulesets/ID --input ruleset.json` with `bypass_actors` reduced.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityLow,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_repo",
	Violates: func(a asset.Asset) bool {
		return a.Metadata["archived"] != "true" && a.Metadata["ruleset_bypass_present"] == "true"
	},
}

var githubRepoNoRequiredStatusChecks = Check{
	ID:          "github-repo-no-required-status-checks",
	Title:       "GitHub repository default branch does not require status checks",
	Description: "Neither the classic branch protection rule nor an active ruleset (a status-check or required-workflows rule) requires checks to pass before merging into the default branch, so failing tests or scans do not block a merge. Evaluated only when the rule list was read to its end. Severity is low.",
	Remediation: "Console: Settings > Rules > Rulesets > edit the default branch ruleset and enable Require status checks to pass, then add the CI jobs. For a classic rule, tick Require status checks to pass before merging. An organization ruleset (Organization Settings > Repository > Rules) covers many repositories. CLI: `gh api -X POST repos/ORG/REPO/rulesets --input ruleset.json` (or `orgs/ORG/rulesets`) with a `required_status_checks` rule; to change a classic rule, protection must already exist on the branch, then `gh api -X PATCH repos/ORG/REPO/branches/BRANCH/protection/required_status_checks --input checks.json` with `strict` and a `checks` list of `{context, app_id}`.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityLow,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_repo",
	Violates: func(a asset.Asset) bool {
		return a.Metadata["archived"] != "true" && a.Metadata["status_checks_missing"] == "true"
	},
}

var githubAppThirdPartyAdminPermission = Check{
	ID:          "github-app-third-party-admin-permission",
	Title:       "Third-party GitHub App holds a write permission that can change code, secrets or settings",
	Description: "An App owned by another account is installed with write access to administration, workflows, Actions, Dependabot or Codespaces secrets, environments, repository hooks, contents, or the organization's administration, secrets, Dependabot secrets, personal access tokens, self-hosted runners, members or hooks. Such an App can push code, change settings, edit workflow files, replace Actions secrets, add webhooks, register runners or change who belongs to the organization, and anyone who compromises the App inherits that. Own, first-party and enterprise-owned Apps, suspended installations and installations not observed in this sweep do not fire. Third-party Apps are visible only with the optional organization Administration: read. Severity is high.",
	Remediation: "Console: Organization Settings > GitHub Apps (Installed) > Configure the App, review its permissions and repository access, and uninstall it or ask the vendor for a narrower permission set. CLI: `gh api orgs/ORG/installations` lists installations; `gh api -X DELETE app/installations/ID` (as the App) or the Uninstall button removes one.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityHigh,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_app_installation",
	Violates:    func(a asset.Asset) bool { return a.Metadata["third_party_high_risk_write"] == "true" },
}

var githubAppAllReposWrite = Check{
	ID:          "github-app-all-repos-write",
	Title:       "Third-party GitHub App has write access on every repository",
	Description: "An App owned by another account is installed on all repositories of the account, present and future, with at least one write permission. Anyone who compromises it reaches every repository, including those created later. Scoping it to the repositories it needs limits what a compromise can reach. Own, first-party and enterprise-owned Apps, suspended installations and installations not observed in this sweep do not fire. Third-party Apps are visible only with the optional organization Administration: read. Severity is medium.",
	Remediation: "Console only: Organization Settings > GitHub Apps (Installed) > Configure the App > Repository access > Only select repositories, and pick the ones it needs. GitHub offers no API to change an installation from All to Selected; once it is Selected, repositories can be added through the API.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_app_installation",
	Violates:    func(a asset.Asset) bool { return a.Metadata["third_party_all_repos_write"] == "true" },
}

var githubAppSuspendedInstalled = Check{
	ID:          "github-app-suspended-installed",
	Title:       "Suspended third-party GitHub App is still installed",
	Description: "A third-party App installation is suspended but not removed. It grants nothing while suspended, but anyone with the right to unsuspend it restores the full permission set without a new approval. Installations not observed in this sweep do not fire, and third-party Apps are visible only with the optional organization Administration: read. Severity is info.",
	Remediation: "Console: Organization Settings > GitHub Apps (Installed) > Configure the App > Uninstall, if it is no longer needed. CLI: `gh api -X DELETE app/installations/INSTALLATION_ID` authenticated as the App, or use the Uninstall button.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityInfo,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_app_installation",
	Violates:    func(a asset.Asset) bool { return a.Metadata["third_party_suspended"] == "true" },
}

// noActiveRules reports that the rule types were written and are empty: an
// absent key is not an empty list.
func noActiveRules(a asset.Asset) bool {
	types, written := a.Metadata["ruleset_rule_types"]
	return written && types == ""
}
