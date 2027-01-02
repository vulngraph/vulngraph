package github

import "slices"

// github_app_installation metadata keys that say, per posture check, whether a
// third-party App holds the gap: "true" it does, "false" it does not. They are
// written only for an installation read in this sweep whose owner and
// permissions are known; a row kept from an earlier sweep carries none, and a
// check reads their absence as unknown.
const (
	metaThirdPartyHighRiskWrite = "third_party_high_risk_write"
	metaThirdPartyAllReposWrite = "third_party_all_repos_write"
	metaThirdPartySuspended     = "third_party_suspended"
)

// highRiskPermissions are the installation permissions whose write level lets
// an App change code, settings, workflows, secrets (Actions, Dependabot and
// Codespaces), webhooks, runners or membership.
var highRiskPermissions = []string{
	"administration", "workflows", "secrets", "contents", "environments", "repository_hooks",
	"organization_administration", "organization_secrets", "organization_self_hosted_runners",
	"members", "organization_hooks", "dependabot_secrets", "codespaces_secrets", "organization_codespaces_secrets",
	"organization_dependabot_secrets", "organization_personal_access_tokens",
}

// thirdPartyPosture judges an installation of another account's App. Own,
// first-party and enterprise-owned Apps never have a gap, and a suspended
// installation grants nothing.
func thirdPartyPosture(i appInstallation, relationship string) map[string]string {
	if i.Coverage != "observed" || relationship == "unknown" || i.Permissions == nil {
		return nil
	}
	thirdParty := relationship == "third_party"
	active := thirdParty && i.SuspendedAt == nil
	return map[string]string{
		metaThirdPartyHighRiskWrite: boolString(active && holdsWrite(i.Permissions, highRiskPermissions)),
		metaThirdPartyAllReposWrite: boolString(active && i.Selection == "all" && holdsRepositoryWrite(i.Permissions)),
		metaThirdPartySuspended:     boolString(thirdParty && i.SuspendedAt != nil),
	}
}

// holdsWrite reports write or admin on any of the named permissions, or on any
// permission when none is named.
func holdsWrite(permissions map[string]string, names []string) bool {
	for name, level := range permissions {
		if (level == "write" || level == "admin") && (len(names) == 0 || slices.Contains(names, name)) {
			return true
		}
	}
	return false
}

func boolString(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// GitHub's repository permission names, excluding organization-scoped grants.
var repositoryWritePermissions = []string{
	"actions", "actions_variables", "administration", "artifact_metadata", "attestations", "checks", "code_scanning_alerts", "codespaces", "codespaces_lifecycle_admin", "codespaces_metadata", "codespaces_secrets", "contents", "custom_properties", "dependabot_secrets", "deployments", "discussions", "environments", "issues", "merge_queues", "metadata", "packages", "pages", "pull_requests", "repository_advisories", "repository_custom_properties", "repository_hooks", "repository_projects", "secret_scanning_alerts", "secrets", "security_events", "single_file", "statuses", "variables", "vulnerability_alerts", "workflows",
}

func holdsRepositoryWrite(permissions map[string]string) bool {
	return holdsWrite(permissions, repositoryWritePermissions)
}
