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
	Description: "Neither a branch protection rule nor an active ruleset requires an approving pull request review on the default branch, so a change can merge with no second person reading it. A repository whose rules could not be read, and an archived repository are not evaluated. A repository whose active pull-request ruleset has bypass actors is evaluated but clean here: github-repo-ruleset-bypass-actors reports it. Severity is medium.",
	Remediation: "Console: Settings > Rules > Rulesets > New branch ruleset, target the default branch, enable Require a pull request before merging with at least 1 required approval, and leave the bypass list empty. For many repositories use an organization ruleset (Organization Settings > Repository > Rules). CLI: `gh api -X POST repos/ORG/REPO/rulesets --input ruleset.json` (or `orgs/ORG/rulesets`) with a `pull_request` rule of `required_approving_review_count` 1 and `enforcement` `active`.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_repo",
	// An unknown review state is not an answer, so it never closes a finding.
	Conclusive: reviewSettled,
	Violates: func(a asset.Asset) bool {
		return a.Metadata["review_required"] == "false" &&
			a.Metadata["archived"] != "true" &&
			a.Metadata["ruleset_coverage"] == "observed" &&
			a.Metadata["ruleset_review_bypass_actors"] == "0"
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
	// No required review cannot violate this check once the rules are known to
	// have been read; a required one always carries its admin setting.
	Conclusive: func(a asset.Asset) bool {
		return reviewSettled(a) &&
			(a.Metadata["review_required"] == "false" || a.Metadata["ruleset_rules_complete"] == "true" || a.Metadata["review_source"] != "branch_protection")
	},
	Violates: func(a asset.Asset) bool {
		return a.Metadata["review_required"] == "true" &&
			a.Metadata["review_source"] == "branch_protection" &&
			a.Metadata["review_admin_enforced"] == "false" &&
			a.Metadata["ruleset_rules_complete"] == "true" &&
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
	Conclusive: func(a asset.Asset) bool {
		return reviewSettled(a) &&
			(a.Metadata["review_required"] == "false" || a.Metadata["ruleset_rules_complete"] == "true" || a.Metadata["review_dismisses_stale"] == "true")
	},
	Violates: func(a asset.Asset) bool {
		return a.Metadata["review_required"] == "true" &&
			a.Metadata["review_dismisses_stale"] == "false" &&
			a.Metadata["ruleset_rules_complete"] == "true" &&
			a.Metadata["archived"] != "true"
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
	Conclusive: func(a asset.Asset) bool {
		return a.Metadata["ruleset_rules_complete"] == "true" || hasRuleType(a, "NON_FAST_FORWARD")
	},
	Violates: func(a asset.Asset) bool {
		return a.Metadata["archived"] != "true" &&
			rulesObserved(a) &&
			!hasRuleType(a, "NON_FAST_FORWARD") &&
			a.Metadata["classic_allows_force_push"] == "true"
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
	Conclusive: func(a asset.Asset) bool {
		return a.Metadata["ruleset_rules_complete"] == "true" || nonZeroCount(a.Metadata["ruleset_bypass_actors"])
	},
	Violates: func(a asset.Asset) bool {
		return a.Metadata["archived"] != "true" &&
			a.Metadata["ruleset_coverage"] == "observed" &&
			nonZeroCount(a.Metadata["ruleset_bypass_actors"])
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
	Conclusive: func(a asset.Asset) bool {
		return a.Metadata["ruleset_rules_complete"] == "true" || requiresChecks(a)
	},
	Violates: func(a asset.Asset) bool {
		return a.Metadata["archived"] != "true" &&
			rulesObserved(a) &&
			!requiresChecks(a) &&
			a.Metadata["classic_requires_status_checks"] == "false"
	},
}

var githubAppThirdPartyAdminPermission = Check{
	ID:          "github-app-third-party-admin-permission",
	Title:       "Third-party GitHub App holds a write permission that can change code, secrets or settings",
	Description: "An App owned by another account is installed with write access to administration, workflows, secrets, environments, repository hooks, contents, or the organization's administration, secrets, self-hosted runners, members or hooks. Such an App can push code, change settings, edit workflow files, replace Actions secrets, add webhooks, register runners or change who belongs to the organization, and anyone who compromises the App inherits that. Own, first-party and enterprise-owned Apps, suspended installations and installations not observed in this sweep are not evaluated. Third-party Apps are visible only with the optional organization Administration: read. Severity is high.",
	Remediation: "Console: Organization Settings > GitHub Apps (Installed) > Configure the App, review its permissions and repository access, and uninstall it or ask the vendor for a narrower permission set. CLI: `gh api orgs/ORG/installations` lists installations; `gh api -X DELETE app/installations/ID` (as the App) or the Uninstall button removes one.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityHigh,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_app_installation",
	TableProbes: []string{`{"administration":"write"}`},
	Conclusive:  appObserved,
	Violates: func(a asset.Asset) bool {
		return a.Metadata["coverage"] == "observed" &&
			a.Metadata["app_relationship"] == "third_party" &&
			a.Metadata["suspended"] == "false" &&
			holdsWrite(a.Metadata["permissions"], highRiskPermissions...)
	},
}

var githubAppAllReposWrite = Check{
	ID:          "github-app-all-repos-write",
	Title:       "Third-party GitHub App has write access on every repository",
	Description: "An App owned by another account is installed on all repositories of the account, present and future, with at least one write permission. Anyone who compromises it reaches every repository, including those created later. Scoping it to the repositories it needs limits what a compromise can reach. Own, first-party and enterprise-owned Apps, suspended installations and installations not observed in this sweep are not evaluated. Third-party Apps are visible only with the optional organization Administration: read. Severity is medium.",
	Remediation: "Console only: Organization Settings > GitHub Apps (Installed) > Configure the App > Repository access > Only select repositories, and pick the ones it needs. GitHub offers no API to change an installation from All to Selected; once it is Selected, repositories can be added through the API.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_app_installation",
	TableProbes: []string{`{"administration":"write"}`},
	Conclusive:  appObserved,
	Violates: func(a asset.Asset) bool {
		return a.Metadata["coverage"] == "observed" &&
			a.Metadata["app_relationship"] == "third_party" &&
			a.Metadata["suspended"] == "false" &&
			a.Metadata["repository_selection"] == "all" &&
			holdsWrite(a.Metadata["permissions"])
	},
}

var githubAppSuspendedInstalled = Check{
	ID:          "github-app-suspended-installed",
	Title:       "Suspended third-party GitHub App is still installed",
	Description: "A third-party App installation is suspended but not removed. It grants nothing while suspended, but anyone with the right to unsuspend it restores the full permission set without a new approval. Installations not observed in this sweep are not evaluated, and third-party Apps are visible only with the optional organization Administration: read. Severity is info.",
	Remediation: "Console: Organization Settings > GitHub Apps (Installed) > Configure the App > Uninstall, if it is no longer needed. CLI: `gh api -X DELETE app/installations/INSTALLATION_ID` authenticated as the App, or use the Uninstall button.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityInfo,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_app_installation",
	Conclusive:  appObserved,
	Violates: func(a asset.Asset) bool {
		return a.Metadata["coverage"] == "observed" &&
			a.Metadata["app_relationship"] == "third_party" && a.Metadata["suspended"] == "true"
	},
}

// highRiskPermissions are the installation permissions whose write level lets
// an App change code, settings, workflows, secrets, webhooks or runners.
var highRiskPermissions = []string{
	"administration", "workflows", "secrets", "contents", "environments", "repository_hooks",
	"organization_administration", "organization_secrets", "organization_self_hosted_runners",
	"members", "organization_hooks",
}

// appObserved reports that the installation row was seen in this sweep and its
// owner is known. A row kept from an earlier sweep carries coverage "unknown"
// and must never prove a current grant, nor close a finding.
func appObserved(a asset.Asset) bool {
	return a.Metadata["coverage"] == "observed" && a.Metadata["app_relationship"] != "unknown"
}

// reviewSettled reports that review_required is a real answer. "true" is, and
// so is "false" only when the branch's rules were also read: the collector
// states "false" for a rule it could not classify, and that rule might have
// required a review.
func reviewSettled(a asset.Asset) bool {
	switch a.Metadata["review_required"] {
	case "true":
		return true
	case "false":
		return a.Metadata["ruleset_coverage"] == "observed"
	}
	return false
}

// requiresChecks reports an active status-check or required-workflows rule.
func requiresChecks(a asset.Asset) bool {
	return hasRuleType(a, "REQUIRED_STATUS_CHECKS") || hasRuleType(a, "WORKFLOWS")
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
