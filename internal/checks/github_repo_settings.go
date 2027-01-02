package checks

import (
	"strconv"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// Repository security settings (internal/collect/github/repo_settings.go). Each
// check reads one key the collector writes only for a setting it read, so an
// unread, forbidden or null setting neither fires nor lets a finding close.
// Archived repositories are not judged.

var githubRepoNoSecretScanning = Check{
	ID:          "github-repo-no-secret-scanning",
	Title:       "GitHub repository does not have secret scanning enabled",
	Description: "GitHub reports secret scanning as disabled in the repository's security_and_analysis settings, so a credential committed to it raises no alert. Public repositories are not excluded: GitHub's own documentation says secret scanning is on for them, so one shown as disabled here deserves a look. A repository whose settings could not be read (the check needs the App's Administration: read, the one-request-per-repo read may be switched off with repo_security_settings=off, and GitHub omits the setting for a caller that cannot administer the repository) is not judged, and an archived repository does not fire. Severity is medium.",
	Remediation: "Console: Settings > Advanced Security (Code security) > Secret scanning > Enable; private repositories may need a GitHub plan or licence that includes secret scanning. CLI: `gh api -X PATCH repos/ORG/REPO -f 'security_and_analysis[secret_scanning][status]=enabled'`. For many repositories use Organization Settings > Code security > Configurations.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_repo",
	Violates: func(a asset.Asset) bool {
		return a.Metadata["archived"] != "true" && a.Metadata["secret_scanning"] == "disabled"
	},
}

var githubRepoNoPushProtection = Check{
	ID:          "github-repo-no-push-protection",
	Title:       "GitHub repository does not have secret scanning push protection enabled",
	Description: "GitHub reports push protection as disabled in the repository's security_and_analysis settings, so a push containing a supported secret is not blocked before it lands. A repository with secret scanning off usually fires both checks, since GitHub may leave the push protection status out when scanning is off. A repository whose settings could not be read is not judged, and an archived repository does not fire. Severity is low.",
	Remediation: "Console: Settings > Advanced Security (Code security) > Push protection > Enable (secret scanning must be on first). CLI: `gh api -X PATCH repos/ORG/REPO -f 'security_and_analysis[secret_scanning_push_protection][status]=enabled'`. For many repositories use Organization Settings > Code security > Configurations.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityLow,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_repo",
	Violates: func(a asset.Asset) bool {
		return a.Metadata["archived"] != "true" && a.Metadata["secret_scanning_push_protection"] == "disabled"
	},
}

var githubRepoNoDependabotAlerts = Check{
	ID:          "github-repo-no-dependabot-alerts",
	Title:       "GitHub repository does not have Dependabot alerts enabled",
	Description: "GitHub reports vulnerability alerts as disabled for the repository (the GraphQL field hasVulnerabilityAlertsEnabled), so GitHub raises no alert when a dependency has a known vulnerability. A repository whose setting came back null, was refused or was not read is not judged, and an archived repository does not fire. Severity is low.",
	Remediation: "Console: Settings > Advanced Security (Code security) > Dependabot alerts > Enable. CLI: `gh api -X PUT repos/ORG/REPO/vulnerability-alerts`. For many repositories use Organization Settings > Code security > Configurations.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityLow,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_repo",
	Violates: func(a asset.Asset) bool {
		return a.Metadata["archived"] != "true" && a.Metadata["dependabot_alerts"] == "disabled"
	},
}

var githubRepoWriteDeployKey = Check{
	ID:          "github-repo-write-deploy-key",
	Title:       "GitHub repository has a deploy key with write access",
	Description: "At least one deploy key on the repository can push to it. A deploy key is an SSH key held by a machine, with no person behind it and no two-factor login, so whoever holds the private key can write to the repository without passing a review that applies to people. A positive count is a lower bound when the list is truncated; a truncated list with no observed write key is unknown. An archived repository does not fire. Severity is medium.",
	Remediation: "Delete the write-enabled deploy key and re-add it as read-only, or replace it with a scoped GitHub App; a deploy key's access cannot be edited in place. Console: Settings > Deploy keys > delete the key, and add it again with Allow write access unticked if it only needs to read. CLI: `gh api repos/ORG/REPO/keys` lists the keys with their `read_only` flag, `gh api -X DELETE repos/ORG/REPO/keys/ID` removes one, and `gh repo deploy-key add KEYFILE` adds a read-only key unless `--allow-write` is passed. Check what uses the key before deleting it.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_repo",
	Violates: func(a asset.Asset) bool {
		n, err := strconv.Atoi(a.Metadata["deploy_keys_write"])
		return a.Metadata["archived"] != "true" && err == nil && n > 0
	},
}

var githubRepoNoSecurityPolicy = Check{
	ID:          "github-repo-no-security-policy",
	Title:       "GitHub repository has no security policy",
	Description: "GitHub reports no security policy (isSecurityPolicyEnabled is false), so a person who finds a vulnerability has no stated way to report it. Whether GitHub counts a policy inherited from the organization's .github repository is not verified here. A repository whose field came back null or was not read is not judged, and an archived repository does not fire. Severity is info.",
	Remediation: "Console: Security > Policy > Start setup, which commits a SECURITY.md. Or add a SECURITY.md to the repository root, docs/ or .github/ by hand, saying where to report and what response to expect. For the organization, a SECURITY.md in its .github repository is the default for repositories without their own; check on one repository that GitHub then shows it as a policy.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityInfo,
	Provider:    asset.ProviderGitHub,
	AssetType:   "github_repo",
	Violates: func(a asset.Asset) bool {
		return a.Metadata["archived"] != "true" && a.Metadata["has_security_policy"] == "false"
	},
}
