package checks

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

func ociMonitoringChecks() []Check {
	return []Check{
		Check{
			ID: "oci-no-default-tags", Title: "Tenancy has no default tag that records the creating principal",
			Description: "No active tag default in the root compartment has the value ${iam.principal.name} (CIS OCI 4.1), so new resources are not stamped with the user or service that created them.",
			Remediation: "Create a tag namespace with a tag such as CreatedBy, then add a tag default for it in the root compartment with the value ${iam.principal.name}.",
			Type:        "hygiene", Severity: finding.SeverityInfo, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates: func(a asset.Asset) bool { return a.Metadata["tag_default_principal_name_count"] == "0" },
		},
		Check{
			ID: "oci-no-notification-subscription", Title: "No active notification subscription exists",
			Description: "No active subscription exists in any compartment and connected region the connector read (CIS OCI 4.2), so alerts from Events rules and alarms reach nobody.",
			Remediation: "Create a Notifications topic and subscribe an email address, Slack channel or paging endpoint to it.",
			Type:        "logging", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates: func(a asset.Asset) bool { return a.Metadata["active_subscription_count"] == "0" },
		},
		Check{
			ID: "oci-subnet-no-flow-logs", Title: "Subnet has no VCN flow logs",
			Description: "No enabled flow log covers the subnet (CIS OCI 4.13), neither on the subnet itself nor on its VCN, so its traffic cannot be reconstructed during an investigation.",
			Remediation: "Enable a flow log for the subnet or its VCN in the Logging service (Logs, Enable service log, Flow Logs).",
			Type:        "logging", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: "oci_subnet",
			Violates: func(a asset.Asset) bool { return a.Metadata["flow_logs_enabled"] == "false" },
		},
		Check{
			ID: "oci-cloud-guard-disabled", Title: "Cloud Guard is not enabled in the tenancy",
			Description: "Cloud Guard reports a status other than ENABLED for the root compartment (CIS OCI 4.14), so its detector recipes raise no problems.",
			Remediation: "Enable Cloud Guard in the tenancy (Identity and Security, Cloud Guard, Enable) and choose a reporting region.",
			Type:        "misconfiguration", Severity: finding.SeverityMedium, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates: func(a asset.Asset) bool {
				s, ok := a.Metadata["cloud_guard_status"]
				return ok && s != "ENABLED"
			},
			EvidenceFor: func(a asset.Asset) map[string]string {
				return map[string]string{"status": a.Metadata["cloud_guard_status"]}
			},
		},
		Check{
			ID: "oci-kms-key-not-rotated", Title: "Vault key has not been rotated in a year",
			Description: "An enabled key neither rotates automatically at least once a year nor has a current key version younger than 365 days (CIS OCI 4.16). The age is that of the version the key is using now.",
			Remediation: "Enable automatic rotation with an interval of 365 days or less on the key, or rotate it manually.",
			Type:        "hygiene", Severity: finding.SeverityMedium, Provider: asset.ProviderOCI, AssetType: "oci_kms_key",
			Violates: func(a asset.Asset) bool {
				interval, okInterval := ociNumber(a, "auto_rotation_interval_days")
				return okInterval && !(interval > 0 && interval <= 365) && a.Metadata["current_version_overdue"] == "true"
			},
			EvidenceFor: func(a asset.Asset) map[string]string {
				return map[string]string{"version_age_days": a.Metadata["current_version_age_days"], "auto_rotation_interval_days": a.Metadata["auto_rotation_interval_days"]}
			},
		},
		Check{
			ID: "oci-bucket-no-write-logging", Title: "Object Storage bucket has no write-event logging",
			Description: "No enabled Object Storage write log exists for the bucket (CIS OCI 4.17), so object creation, overwrite and deletion are not recorded.",
			Remediation: "Enable the Object Storage write-event service log for the bucket in the Logging service.",
			Type:        "logging", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: "oci_bucket",
			Violates: func(a asset.Asset) bool { return a.Metadata["write_logging_enabled"] == "false" },
		},
	}
}
