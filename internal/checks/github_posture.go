package checks

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// The repo checks read the review keys of ADR 107 and the ruleset keys of the
// GitHub collector. Every key is written only when observed, so a missing or
// "unknown" value never fires a check.

var githubRepoNoRequiredReview = Check{
	ID:          "github-repo-no-required-review",
	Title:       "GitHub repository default branch does not require an approving review",
	Description: "Neither a branch protection rule nor an active ruleset requires an approving pull request review on the default branch, so a change can merge with no second person reading it. A repository whose rules could not be read, an archived repository, and a repository where an active ruleset has bypass actors (reported by github-repo-ruleset-bypass-actors) are not evaluated. Severity is medium.",
	Remediation: "Console: Settings > Rules > Rulesets > New branch ruleset, target the default branch, enable Require a pull request before merging with at least 1 required approval, and leave the bypass list empty. CLI: `gh api -X POST repos/ORG/REPO/rulesets --input ruleset.json` with a `pull_request` rule of `required_approving_review_count` 1 and `enforcement` `active`.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_repo",
	Violates: func(a asset.Asset) bool {
		return a.Metadata["review_required"] == "false" &&
			a.Metadata["archived"] != "true" &&
			a.Metadata["ruleset_bypass_actors"] == "0" &&
			!nonZeroCount(a.Metadata["review_bypass_actors"])
	},
}

var githubRepoAdminsBypassReview = Check{
	ID:          "github-repo-admins-bypass-review",
	Title:       "GitHub repository review rule does not apply to administrators",
	Description: "The default branch requires an approving review, but its classic branch protection rule does not enforce it on administrators, so any repository admin can merge without one. Only repositories with a classic rule are evaluated. Severity is low.",
	Remediation: "Console: Settings > Branches > edit the branch protection rule and tick Do not allow bypassing the above settings. CLI: `gh api -X POST repos/ORG/REPO/branches/BRANCH/protection/enforce_admins`.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityLow,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_repo",
	Violates: func(a asset.Asset) bool {
		return a.Metadata["review_required"] == "true" &&
			a.Metadata["review_admin_enforced"] == "false" &&
			a.Metadata["archived"] != "true"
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
		return a.Metadata["review_required"] == "true" &&
			a.Metadata["review_dismisses_stale"] == "false" &&
			a.Metadata["archived"] != "true"
	},
}

var githubRepoForcePushAllowed = Check{
	ID:          "github-repo-force-push-allowed",
	Title:       "GitHub repository default branch allows force pushes",
	Description: "Nothing blocks force pushes to the default branch: no active ruleset has a non-fast-forward rule, and the classic branch protection rule is absent or allows them. A force push can rewrite history and erase the record of a change. Evaluated only when the rule list was read to its end. Severity is medium.",
	Remediation: "Console: Settings > Rules > Rulesets > New branch ruleset, target the default branch and enable Block force pushes. For a classic rule, untick Allow force pushes. CLI: `gh api -X PUT repos/ORG/REPO/branches/BRANCH/protection` with `allow_force_pushes` false.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_repo",
	Violates: func(a asset.Asset) bool {
		return a.Metadata["archived"] != "true" &&
			rulesObserved(a) &&
			!hasRuleType(a, "NON_FAST_FORWARD") &&
			(a.Metadata["branch_protection"] == "disabled" || a.Metadata["classic_allows_force_push"] == "true")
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
		return a.Metadata["archived"] != "true" &&
			a.Metadata["ruleset_coverage"] == "observed" &&
			nonZeroCount(a.Metadata["ruleset_bypass_actors"])
	},
}

var githubRepoNoRequiredStatusChecks = Check{
	ID:          "github-repo-no-required-status-checks",
	Title:       "GitHub repository default branch does not require status checks",
	Description: "Neither the classic branch protection rule nor an active ruleset requires status checks to pass before merging into the default branch, so failing tests or scans do not block a merge. Evaluated only when the rule list was read to its end. Severity is low.",
	Remediation: "Console: Settings > Rules > Rulesets > edit the default branch ruleset and enable Require status checks to pass, then add the CI jobs. For a classic rule, tick Require status checks to pass before merging. CLI: `gh api -X PATCH repos/ORG/REPO/branches/BRANCH/protection/required_status_checks -f strict=true -f 'contexts[]=ci'`.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityLow,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_repo",
	Violates: func(a asset.Asset) bool {
		return a.Metadata["archived"] != "true" &&
			rulesObserved(a) &&
			!hasRuleType(a, "REQUIRED_STATUS_CHECKS") &&
			(a.Metadata["branch_protection"] == "disabled" || a.Metadata["classic_requires_status_checks"] == "false")
	},
}

var githubAppThirdPartyAdminPermission = Check{
	ID:          "github-app-third-party-admin-permission",
	Title:       "Third-party GitHub App holds a write permission that can change code, secrets or settings",
	Description: "An App owned by another account is installed with write access to administration, workflows, secrets or contents. Such an App can push code, change repository settings, edit workflow files or read and replace Actions secrets, and anyone who compromises the App inherits that. Own, first-party and enterprise-owned Apps and suspended installations are not evaluated. Severity is high.",
	Remediation: "Console: Organization Settings > GitHub Apps (Installed) > Configure the App, review its permissions and repository access, and uninstall it or ask the vendor for a narrower permission set. CLI: `gh api orgs/ORG/installations` lists installations; `gh api -X DELETE app/installations/ID` (as the App) or the Uninstall button removes one.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityHigh,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_app_installation",
	TableProbes: []string{`{"administration":"write"}`},
	Violates: func(a asset.Asset) bool {
		return a.Metadata["app_relationship"] == "third_party" &&
			a.Metadata["suspended"] == "false" &&
			holdsWrite(a.Metadata["permissions"], "administration", "workflows", "secrets", "contents")
	},
}

var githubAppAllReposWrite = Check{
	ID:          "github-app-all-repos-write",
	Title:       "Third-party GitHub App has write access on every repository",
	Description: "An App owned by another account is installed on all repositories of the account, present and future, with at least one write permission. Scoping it to the repositories it needs limits what a compromise can reach. Own, first-party and enterprise-owned Apps and suspended installations are not evaluated. Severity is medium.",
	Remediation: "Console: Organization Settings > GitHub Apps (Installed) > Configure the App > Repository access > Only select repositories, and pick the ones it needs. CLI: `gh api -X PUT user/installations/INSTALLATION_ID/repositories/REPO_ID` adds a repository to a selected-repositories installation.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_app_installation",
	TableProbes: []string{`{"administration":"write"}`},
	Violates: func(a asset.Asset) bool {
		return a.Metadata["app_relationship"] == "third_party" &&
			a.Metadata["suspended"] == "false" &&
			a.Metadata["repository_selection"] == "all" &&
			holdsWrite(a.Metadata["permissions"])
	},
}

var githubAppSuspendedInstalled = Check{
	ID:          "github-app-suspended-installed",
	Title:       "Suspended third-party GitHub App is still installed",
	Description: "A third-party App installation is suspended but not removed. It grants nothing while suspended, but anyone with the right to unsuspend it restores the full permission set without a new approval. Severity is info.",
	Remediation: "Console: Organization Settings > GitHub Apps (Installed) > Configure the App > Uninstall, if it is no longer needed. CLI: `gh api -X DELETE app/installations/INSTALLATION_ID` authenticated as the App, or use the Uninstall button.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityInfo,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_app_installation",
	Violates: func(a asset.Asset) bool {
		return a.Metadata["app_relationship"] == "third_party" && a.Metadata["suspended"] == "true"
	},
}

// rulesObserved reports that the default branch's rules were read to their end.
func rulesObserved(a asset.Asset) bool {
	return a.Metadata["ruleset_coverage"] == "observed" && a.Metadata["ruleset_rules_complete"] == "true"
}

// noActiveRules reports that the rule types were written and are empty: an
// absent key is not an empty list.
func noActiveRules(a asset.Asset) bool {
	types, written := a.Metadata["ruleset_rule_types"]
	return written && types == ""
}

func hasRuleType(a asset.Asset, ruleType string) bool {
	return slices.Contains(strings.Split(a.Metadata["ruleset_rule_types"], ","), ruleType)
}

// nonZeroCount is true for a count above zero; "unknown", "" and garbage are not.
func nonZeroCount(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n > 0
}

// holdsWrite reports whether the permissions JSON grants write or admin on any
// of the named permissions, or on any permission when none is named. An absent,
// "unknown" or malformed value holds nothing.
func holdsWrite(permissionsJSON string, names ...string) bool {
	var perms map[string]string
	if json.Unmarshal([]byte(permissionsJSON), &perms) != nil {
		return false
	}
	for name, level := range perms {
		if (level == "write" || level == "admin") && (len(names) == 0 || slices.Contains(names, name)) {
			return true
		}
	}
	return false
}
