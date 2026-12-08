package checks

import (
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// ociEventControl is one CIS Events-rule control. A control is met when every
// type of any one alternative is watched.
type ociEventControl struct {
	control      string
	alternatives [][]string
}

func ociControl(control string, types ...string) ociEventControl {
	return ociEventControl{control: control, alternatives: [][]string{types}}
}

const (
	ociIdentityEvents = "com.oraclecloud.identitycontrolplane."
	ociNetworkEvents  = "com.oraclecloud.virtualnetwork."
	ociNATEvents      = "com.oraclecloud.natgateway."
	ociServiceGWEvent = "com.oraclecloud.servicegateway."
)

// ociCloudGuardEvents are the Cloud Guard problem events CIS 4.15 expects a
// rule in the Cloud Guard reporting region to watch.
var ociCloudGuardEvents = []string{"com.oraclecloud.cloudguard.problemdetected", "com.oraclecloud.cloudguard.problemdismissed", "com.oraclecloud.cloudguard.problemremediated"}

// ociRequiredEvents are the event types an Events rule must notify on for the
// CIS OCI 4.3-4.12 and 4.18 controls, as the collector normalizes them (lower
// case, without a .begin or .end suffix). One evaluator matches the collected
// types against it, so a new control is a row here, not a new check. Control
// 4.4 accepts the current add/remove names or the legacy create/delete names.
var ociRequiredEvents = []ociEventControl{
	ociControl("4.3", ociIdentityEvents+"createidentityprovider", ociIdentityEvents+"deleteidentityprovider", ociIdentityEvents+"updateidentityprovider"),
	{control: "4.4", alternatives: [][]string{
		{ociIdentityEvents + "addidpgroupmapping", ociIdentityEvents + "removeidpgroupmapping", ociIdentityEvents + "updateidpgroupmapping"},
		{ociIdentityEvents + "createidpgroupmapping", ociIdentityEvents + "deleteidpgroupmapping", ociIdentityEvents + "updateidpgroupmapping"},
	}},
	ociControl("4.5", ociIdentityEvents+"creategroup", ociIdentityEvents+"deletegroup", ociIdentityEvents+"updategroup"),
	ociControl("4.6", ociIdentityEvents+"createpolicy", ociIdentityEvents+"deletepolicy", ociIdentityEvents+"updatepolicy"),
	ociControl("4.7", ociIdentityEvents+"createuser", ociIdentityEvents+"deleteuser", ociIdentityEvents+"updateuser", ociIdentityEvents+"updateusercapabilities", ociIdentityEvents+"updateuserstate"),
	ociControl("4.8", ociNetworkEvents+"createvcn", ociNetworkEvents+"deletevcn", ociNetworkEvents+"updatevcn"),
	ociControl("4.9", ociNetworkEvents+"changeroutetablecompartment", ociNetworkEvents+"createroutetable", ociNetworkEvents+"deleteroutetable", ociNetworkEvents+"updateroutetable"),
	ociControl("4.10", ociNetworkEvents+"changesecuritylistcompartment", ociNetworkEvents+"createsecuritylist", ociNetworkEvents+"deletesecuritylist", ociNetworkEvents+"updatesecuritylist"),
	ociControl("4.11", ociNetworkEvents+"changenetworksecuritygroupcompartment", ociNetworkEvents+"createnetworksecuritygroup", ociNetworkEvents+"deletenetworksecuritygroup", ociNetworkEvents+"updatenetworksecuritygroup"),
	ociControl("4.12",
		ociNetworkEvents+"createdrg", ociNetworkEvents+"deletedrg", ociNetworkEvents+"updatedrg",
		ociNetworkEvents+"createdrgattachment", ociNetworkEvents+"deletedrgattachment", ociNetworkEvents+"updatedrgattachment",
		ociNetworkEvents+"changeinternetgatewaycompartment", ociNetworkEvents+"createinternetgateway", ociNetworkEvents+"deleteinternetgateway", ociNetworkEvents+"updateinternetgateway",
		ociNetworkEvents+"changelocalpeeringgatewaycompartment", ociNetworkEvents+"createlocalpeeringgateway", ociNetworkEvents+"deletelocalpeeringgateway", ociNetworkEvents+"updatelocalpeeringgateway",
		ociNATEvents+"changenatgatewaycompartment", ociNATEvents+"createnatgateway", ociNATEvents+"deletenatgateway", ociNATEvents+"updatenatgateway",
		ociServiceGWEvent+"attachserviceid", ociServiceGWEvent+"changeservicegatewaycompartment", ociServiceGWEvent+"createservicegateway", ociServiceGWEvent+"deleteservicegateway", ociServiceGWEvent+"detachserviceid", ociServiceGWEvent+"updateservicegateway"),
	ociControl("4.18", "com.oraclecloud.identitysignon.interactivelogin"),
}

// maxEventPattern bounds the length of a collected event type pattern that the
// matcher honours.
const maxEventPattern = 256

// ociGlobMatch reports whether s matches pattern, where * stands for any run
// of characters (including none) at any position. It never backtracks beyond
// the last star, so its cost is bounded by len(pattern)*len(s).
func ociGlobMatch(pattern, s string) bool {
	p, i, star, mark := 0, 0, -1, 0
	for i < len(s) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, i
			p++
		case p < len(pattern) && pattern[p] == s[i]:
			p++
			i++
		case star >= 0:
			mark++
			i, p = mark, star+1
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

// ociEventWatched reports whether a collected event type covers want. A *
// anywhere in a collected type matches any run of characters. The collector
// strips a .begin or .end suffix from what a rule lists, so a pattern is also
// tried against want with either suffix put back.
func ociEventWatched(collected map[string]bool, want string) bool {
	if collected[want] {
		return true
	}
	forms := [...]string{want, want + ".begin", want + ".end"}
	for t := range collected {
		if !strings.Contains(t, "*") || len(t) > maxEventPattern {
			continue
		}
		for _, f := range forms {
			if ociGlobMatch(t, f) {
				return true
			}
		}
	}
	return false
}

func ociAllWatched(collected map[string]bool, types []string) bool {
	for _, t := range types {
		if !ociEventWatched(collected, t) {
			return false
		}
	}
	return true
}

func ociCollectedTypes(raw string) map[string]bool {
	collected := map[string]bool{}
	for _, t := range strings.Split(raw, ",") {
		collected[t] = true
	}
	return collected
}

// ociMissingEventControls lists the controls whose event types are not all
// watched. The types may come from several rules, because each rule the
// collector keeps is enabled, in the root compartment, free of a data filter
// and has an active notification action: any one of them delivers its events.
// Nil when the rules were not read.
func ociMissingEventControls(a asset.Asset) []string {
	raw, ok := a.Metadata["event_notification_types"]
	if !ok {
		return nil
	}
	collected := ociCollectedTypes(raw)
	var missing []string
	for _, row := range ociRequiredEvents {
		if !slices.ContainsFunc(row.alternatives, func(types []string) bool { return ociAllWatched(collected, types) }) {
			missing = append(missing, row.control)
		}
	}
	return missing
}

// ociCloudGuardEventsMissing reports that the rules of the Cloud Guard
// reporting region do not watch every problem event. It is false when those
// rules were not read.
func ociCloudGuardEventsMissing(a asset.Asset) bool {
	raw, ok := a.Metadata["cloud_guard_event_types"]
	return ok && !ociAllWatched(ociCollectedTypes(raw), ociCloudGuardEvents)
}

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
			ID: "oci-event-notifications-missing", Title: "Events rules do not notify on security-relevant changes",
			Description: "Some CIS controls have event types that no Events rule notifies on: identity provider, IdP group mapping, group, policy and user changes, VCN, route table, security list, network security group and network gateway changes, and local user sign-ins. A rule counts when it is enabled, in the root compartment, has no data filter and has an active Notifications action; a rule with no event type counts for every type. A control may be met by several such rules together. A rule in any connected region counts. One finding lists every missing control.",
			Remediation: "Create Events rules in the root compartment for the listed event types with a Notifications action pointing at a subscribed topic.",
			Type:        "logging", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates: func(a asset.Asset) bool { return len(ociMissingEventControls(a)) > 0 },
			EvidenceFor: func(a asset.Asset) map[string]string {
				return map[string]string{"missing_controls": strings.Join(ociMissingEventControls(a), ", ")}
			},
		},
		Check{
			ID: "oci-cloud-guard-problem-events-missing", Title: "No Events rule notifies on every Cloud Guard problem event",
			Description: "No enabled Events rule in the root compartment of the Cloud Guard reporting region, without a data filter and with an active Notifications action, watches problem detected, dismissed and remediated events together (CIS OCI 4.15). Rules in other regions do not receive Cloud Guard events.",
			Remediation: "In the Cloud Guard reporting region, create an Events rule in the root compartment for the Cloud Guard problem detected, dismissed and remediated events with a Notifications action pointing at a subscribed topic.",
			Type:        "logging", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates: ociCloudGuardEventsMissing,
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
