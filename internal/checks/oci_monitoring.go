package checks

import (
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// ociRequiredEvents are the event types an Events rule must notify on for the
// CIS OCI 4.3-4.12 and 4.15 controls, as the collector normalizes them (lower
// case, without a .begin or .end suffix). One evaluator matches the collected
// types against it, so a new control is a row here, not a new check.
var ociRequiredEvents = []struct {
	control string
	types   []string
}{
	{"4.3", []string{"com.oraclecloud.identitycontrolplane.createidentityprovider", "com.oraclecloud.identitycontrolplane.deleteidentityprovider", "com.oraclecloud.identitycontrolplane.updateidentityprovider"}},
	{"4.4", []string{"com.oraclecloud.identitycontrolplane.createidpgroupmapping", "com.oraclecloud.identitycontrolplane.deleteidpgroupmapping", "com.oraclecloud.identitycontrolplane.updateidpgroupmapping"}},
	{"4.5", []string{"com.oraclecloud.identitycontrolplane.creategroup", "com.oraclecloud.identitycontrolplane.deletegroup", "com.oraclecloud.identitycontrolplane.updategroup"}},
	{"4.6", []string{"com.oraclecloud.identitycontrolplane.createpolicy", "com.oraclecloud.identitycontrolplane.deletepolicy", "com.oraclecloud.identitycontrolplane.updatepolicy"}},
	{"4.7", []string{"com.oraclecloud.identitycontrolplane.createuser", "com.oraclecloud.identitycontrolplane.deleteuser", "com.oraclecloud.identitycontrolplane.updateuser", "com.oraclecloud.identitycontrolplane.updateusercapabilities", "com.oraclecloud.identitycontrolplane.updateuserstate"}},
	{"4.8", []string{"com.oraclecloud.virtualnetwork.createvcn", "com.oraclecloud.virtualnetwork.deletevcn", "com.oraclecloud.virtualnetwork.updatevcn"}},
	{"4.9", []string{"com.oraclecloud.virtualnetwork.changeroutetablecompartment", "com.oraclecloud.virtualnetwork.createroutetable", "com.oraclecloud.virtualnetwork.deleteroutetable", "com.oraclecloud.virtualnetwork.updateroutetable"}},
	{"4.10", []string{"com.oraclecloud.virtualnetwork.changesecuritylistcompartment", "com.oraclecloud.virtualnetwork.createsecuritylist", "com.oraclecloud.virtualnetwork.deletesecuritylist", "com.oraclecloud.virtualnetwork.updatesecuritylist"}},
	{"4.11", []string{"com.oraclecloud.virtualnetwork.changenetworksecuritygroupcompartment", "com.oraclecloud.virtualnetwork.createnetworksecuritygroup", "com.oraclecloud.virtualnetwork.deletenetworksecuritygroup", "com.oraclecloud.virtualnetwork.updatenetworksecuritygroup"}},
	{"4.12", []string{
		"com.oraclecloud.virtualnetwork.createdrg", "com.oraclecloud.virtualnetwork.deletedrg", "com.oraclecloud.virtualnetwork.updatedrg",
		"com.oraclecloud.virtualnetwork.createdrgattachment", "com.oraclecloud.virtualnetwork.deletedrgattachment", "com.oraclecloud.virtualnetwork.updatedrgattachment",
		"com.oraclecloud.virtualnetwork.changeinternetgatewaycompartment", "com.oraclecloud.virtualnetwork.createinternetgateway", "com.oraclecloud.virtualnetwork.deleteinternetgateway", "com.oraclecloud.virtualnetwork.updateinternetgateway",
		"com.oraclecloud.virtualnetwork.changelocalpeeringgatewaycompartment", "com.oraclecloud.virtualnetwork.createlocalpeeringgateway", "com.oraclecloud.virtualnetwork.deletelocalpeeringgateway", "com.oraclecloud.virtualnetwork.updatelocalpeeringgateway",
		"com.oraclecloud.virtualnetwork.changenatgatewaycompartment", "com.oraclecloud.virtualnetwork.createnatgateway", "com.oraclecloud.virtualnetwork.deletenatgateway", "com.oraclecloud.virtualnetwork.updatenatgateway",
		"com.oraclecloud.virtualnetwork.changeservicegatewaycompartment", "com.oraclecloud.virtualnetwork.createservicegateway", "com.oraclecloud.virtualnetwork.deleteservicegateway", "com.oraclecloud.virtualnetwork.updateservicegateway"}},
	{"4.15", []string{"com.oraclecloud.cloudguard.problemdetected"}},
}

// ociEventWatched reports whether a collected event type covers want. A
// trailing * in a collected type covers every type with that prefix.
func ociEventWatched(collected map[string]bool, want string) bool {
	if collected[want] {
		return true
	}
	for t := range collected {
		if p, ok := strings.CutSuffix(t, "*"); ok && strings.HasPrefix(want, p) {
			return true
		}
	}
	return false
}

// ociMissingEventControls lists the controls whose event types are not all
// watched by an enabled rule that notifies a topic. Nil when the rules were
// not read.
func ociMissingEventControls(a asset.Asset) []string {
	raw, ok := a.Metadata["event_notification_types"]
	if !ok {
		return nil
	}
	collected := map[string]bool{}
	for _, t := range strings.Split(raw, ",") {
		collected[t] = true
	}
	var missing []string
	for _, row := range ociRequiredEvents {
		for _, t := range row.types {
			if !ociEventWatched(collected, t) {
				missing = append(missing, row.control)
				break
			}
		}
	}
	return missing
}

func ociMonitoringChecks() []Check {
	return []Check{
		Check{
			ID: "oci-no-default-tags", Title: "Tenancy has no default tags",
			Description: "No tag default is defined in the root compartment (CIS OCI 4.1), so new resources are not stamped with owner or cost-center tags.",
			Remediation: "Create a tag namespace and add tag defaults in the root compartment so every new resource is tagged with its creator.",
			Type:        "hygiene", Severity: finding.SeverityInfo, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates: func(a asset.Asset) bool { return a.Metadata["tag_default_count"] == "0" },
		},
		Check{
			ID: "oci-no-notification-subscription", Title: "No active notification subscription exists",
			Description: "No Notifications topic in the root compartment has an active subscription in the connected regions (CIS OCI 4.2), so alerts from Events rules and alarms reach nobody.",
			Remediation: "Create a Notifications topic in the root compartment and subscribe an email address, Slack channel or paging endpoint to it.",
			Type:        "logging", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates: func(a asset.Asset) bool { return a.Metadata["active_subscription_count"] == "0" },
		},
		Check{
			ID: "oci-event-notifications-missing", Title: "Events rules do not notify on security-relevant changes",
			Description: "No enabled Events rule in the root compartment, without a data filter, sends a notification for every event type of some CIS controls: identity provider, IdP group mapping, group, policy and user changes, VCN, route table, security list, network security group and network gateway changes, and Cloud Guard problems. A rule in any connected region counts. One finding lists every missing control.",
			Remediation: "Create Events rules in the root compartment for the listed event types with a Notifications action pointing at a subscribed topic.",
			Type:        "logging", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates: func(a asset.Asset) bool { return len(ociMissingEventControls(a)) > 0 },
			EvidenceFor: func(a asset.Asset) map[string]string {
				return map[string]string{"missing_controls": strings.Join(ociMissingEventControls(a), ", ")}
			},
		},
		Check{
			ID: "oci-subnet-no-flow-logs", Title: "Subnet has no VCN flow logs",
			Description: "No enabled flow log is attached to the subnet (CIS OCI 4.13), so its traffic cannot be reconstructed during an investigation.",
			Remediation: "Enable a flow log for the subnet in the Logging service (Logs, Enable service log, Flow Logs).",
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
			Description: "An enabled key neither rotates automatically at least once a year nor has a key version younger than 365 days (CIS OCI 4.16).",
			Remediation: "Enable automatic rotation with an interval of 365 days or less on the key, or rotate it manually.",
			Type:        "hygiene", Severity: finding.SeverityMedium, Provider: asset.ProviderOCI, AssetType: "oci_kms_key",
			Violates: func(a asset.Asset) bool {
				interval, okInterval := ociNumber(a, "auto_rotation_interval_days")
				age, okAge := ociNumber(a, "current_version_age_days")
				return okInterval && okAge && !(interval > 0 && interval <= 365) && age > 365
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
