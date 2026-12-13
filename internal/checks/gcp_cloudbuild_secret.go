package checks

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

var gcpCloudBuildTriggerSecret = Check{
	ID:          "gcp-cloudbuild-trigger-secret",
	Title:       "Cloud Build trigger holds a credential in its configuration",
	Description: "A build trigger carries a credential in clear, either in a step environment variable or substitution with a credential-style name, or inside a step argument or script. Trigger configuration is readable by every principal with cloudbuild.builds.list and is echoed into build logs.",
	Remediation: "Store the value in Secret Manager and reference it with availableSecrets in the build configuration, then rotate the exposed credential.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityHigh,
	Provider:    asset.ProviderGCP,
	AssetType:   "cloudbuild_trigger",
	Violates: func(a asset.Asset) bool {
		return a.Metadata["plaintext_secret_env"] != "" || a.Metadata["config_secrets"] != ""
	},
	EvidenceFor: func(a asset.Asset) map[string]string {
		return map[string]string{"variables": a.Metadata["plaintext_secret_env"], "credentials": a.Metadata["config_secrets"]}
	},
}
