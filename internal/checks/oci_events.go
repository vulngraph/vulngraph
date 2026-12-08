package checks

import (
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
// case, without a .begin or .end suffix). Every control has its own check,
// below, and all of them match through this table, so a control's required set
// lives in one place. Control 4.4 accepts the current add/remove names or the
// legacy create/delete names.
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

func ociAnyAlternative(collected map[string]bool, alternatives [][]string) bool {
	for _, types := range alternatives {
		if ociAllWatched(collected, types) {
			return true
		}
	}
	return false
}

func ociCollectedTypes(raw string) map[string]bool {
	collected := map[string]bool{}
	for _, t := range strings.Split(raw, ",") {
		if t != "" {
			collected[t] = true
		}
	}
	return collected
}

// ociEventEvidence is what the collector knows about the Events rules of one
// place: the types watched by rules that deliver to a topic with an active
// subscription, and the types of rules whose delivery is unknown because the
// subscriptions of some scope were not read.
type ociEventEvidence struct{ confirmed, unconfirmed map[string]bool }

// verdict judges a control. It is missing only when no combination of the
// confirmed and the unconfirmed rules could meet it; when only the unconfirmed
// rules could, the answer is unknown.
func (e ociEventEvidence) verdict(alternatives [][]string) (missing, unknown bool) {
	if ociAnyAlternative(e.confirmed, alternatives) {
		return false, false
	}
	possible := map[string]bool{}
	for t := range e.confirmed {
		possible[t] = true
	}
	for t := range e.unconfirmed {
		possible[t] = true
	}
	if ociAnyAlternative(possible, alternatives) {
		return false, true
	}
	return true, false
}

// ociRuleEvents reads the tenancy's rule evidence; ok is false when the rules
// were not read.
func ociRuleEvents(a asset.Asset) (ociEventEvidence, bool) {
	confirmed, okC := a.Metadata["event_notification_types"]
	unconfirmed, okU := a.Metadata["event_notification_unconfirmed_types"]
	return ociEventEvidence{ociCollectedTypes(confirmed), ociCollectedTypes(unconfirmed)}, okC && okU
}

// ociCloudGuardRuleEvents reads the rule evidence of the Cloud Guard reporting
// region.
func ociCloudGuardRuleEvents(a asset.Asset) (ociEventEvidence, bool) {
	confirmed, okC := a.Metadata["cloud_guard_event_types"]
	unconfirmed, okU := a.Metadata["cloud_guard_event_unconfirmed_types"]
	return ociEventEvidence{ociCollectedTypes(confirmed), ociCollectedTypes(unconfirmed)}, okC && okU
}

func ociControlAlternatives(control string) [][]string {
	for _, row := range ociRequiredEvents {
		if row.control == control {
			return row.alternatives
		}
	}
	return nil
}

// ociEventMissing reports that the rules read leave no way to meet control.
func ociEventMissing(a asset.Asset, control string) bool {
	e, ok := ociRuleEvents(a)
	if !ok {
		return false
	}
	missing, _ := e.verdict(ociControlAlternatives(control))
	return missing
}

// ociEventConclusive reports that the rules read settle control either way.
func ociEventConclusive(control string) func(asset.Asset) bool {
	return func(a asset.Asset) bool {
		e, ok := ociRuleEvents(a)
		if !ok {
			return false
		}
		_, unknown := e.verdict(ociControlAlternatives(control))
		return !unknown
	}
}

func ociCloudGuardEventsMissing(a asset.Asset) bool {
	e, ok := ociCloudGuardRuleEvents(a)
	if !ok {
		return false
	}
	missing, _ := e.verdict([][]string{ociCloudGuardEvents})
	return missing
}

func ociCloudGuardEventsConclusive(a asset.Asset) bool {
	e, ok := ociCloudGuardRuleEvents(a)
	if !ok {
		return false
	}
	_, unknown := e.verdict([][]string{ociCloudGuardEvents})
	return !unknown
}

// ociEventRules is the qualification every event control shares. Its wording
// is repeated in each check's description.
const (
	ociEventRuleQualifier = "A rule counts when it is enabled, in the root compartment, has no condition beyond the event type, and sends to a topic with an active subscription; a rule with no event type counts for every type, and an event type may use * anywhere. The types of one control may be spread over several such rules, because each still sends its notifications. A rule in any connected region counts."
	ociEventRemediation   = "Create an Events rule in the root compartment for the event types of the control with a Notifications action pointing at a topic that has an active subscription."
)

func ociEventChecks() []Check {
	return []Check{
		Check{
			ID: "oci-no-idp-change-notification", Title: "No Events rule notifies on identity provider changes",
			Description: "No rule watches the identity provider create, update and delete events (CIS OCI 4.3). " + ociEventRuleQualifier,
			Remediation: ociEventRemediation,
			Type:        "logging", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates:   func(a asset.Asset) bool { return ociEventMissing(a, "4.3") },
			Conclusive: ociEventConclusive("4.3"),
		},
		Check{
			ID: "oci-no-idp-group-mapping-notification", Title: "No Events rule notifies on IdP group mapping changes",
			Description: "No rule watches the IdP group mapping events: add, remove and update, or the older create, delete and update names (CIS OCI 4.4). " + ociEventRuleQualifier,
			Remediation: ociEventRemediation,
			Type:        "logging", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates:   func(a asset.Asset) bool { return ociEventMissing(a, "4.4") },
			Conclusive: ociEventConclusive("4.4"),
		},
		Check{
			ID: "oci-no-group-change-notification", Title: "No Events rule notifies on IAM group changes",
			Description: "No rule watches the group create, update and delete events (CIS OCI 4.5). " + ociEventRuleQualifier,
			Remediation: ociEventRemediation,
			Type:        "logging", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates:   func(a asset.Asset) bool { return ociEventMissing(a, "4.5") },
			Conclusive: ociEventConclusive("4.5"),
		},
		Check{
			ID: "oci-no-policy-change-notification", Title: "No Events rule notifies on IAM policy changes",
			Description: "No rule watches the policy create, update and delete events (CIS OCI 4.6). " + ociEventRuleQualifier,
			Remediation: ociEventRemediation,
			Type:        "logging", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates:   func(a asset.Asset) bool { return ociEventMissing(a, "4.6") },
			Conclusive: ociEventConclusive("4.6"),
		},
		Check{
			ID: "oci-no-user-change-notification", Title: "No Events rule notifies on user changes",
			Description: "No rule watches the user create, update, delete, capability and state change events (CIS OCI 4.7). " + ociEventRuleQualifier,
			Remediation: ociEventRemediation,
			Type:        "logging", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates:   func(a asset.Asset) bool { return ociEventMissing(a, "4.7") },
			Conclusive: ociEventConclusive("4.7"),
		},
		Check{
			ID: "oci-no-vcn-change-notification", Title: "No Events rule notifies on VCN changes",
			Description: "No rule watches the VCN create, update and delete events (CIS OCI 4.8). " + ociEventRuleQualifier,
			Remediation: ociEventRemediation,
			Type:        "logging", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates:   func(a asset.Asset) bool { return ociEventMissing(a, "4.8") },
			Conclusive: ociEventConclusive("4.8"),
		},
		Check{
			ID: "oci-no-route-table-change-notification", Title: "No Events rule notifies on route table changes",
			Description: "No rule watches the route table create, update, delete and change-compartment events (CIS OCI 4.9). " + ociEventRuleQualifier,
			Remediation: ociEventRemediation,
			Type:        "logging", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates:   func(a asset.Asset) bool { return ociEventMissing(a, "4.9") },
			Conclusive: ociEventConclusive("4.9"),
		},
		Check{
			ID: "oci-no-security-list-change-notification", Title: "No Events rule notifies on security list changes",
			Description: "No rule watches the security list create, update, delete and change-compartment events (CIS OCI 4.10). " + ociEventRuleQualifier,
			Remediation: ociEventRemediation,
			Type:        "logging", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates:   func(a asset.Asset) bool { return ociEventMissing(a, "4.10") },
			Conclusive: ociEventConclusive("4.10"),
		},
		Check{
			ID: "oci-no-nsg-change-notification", Title: "No Events rule notifies on network security group changes",
			Description: "No rule watches the network security group create, update, delete and change-compartment events (CIS OCI 4.11). " + ociEventRuleQualifier,
			Remediation: ociEventRemediation,
			Type:        "logging", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates:   func(a asset.Asset) bool { return ociEventMissing(a, "4.11") },
			Conclusive: ociEventConclusive("4.11"),
		},
		Check{
			ID: "oci-no-network-gateway-change-notification", Title: "No Events rule notifies on network gateway changes",
			Description: "No rule watches the DRG, DRG attachment, internet, local peering, NAT and service gateway events, including service gateway attach and detach (CIS OCI 4.12). " + ociEventRuleQualifier,
			Remediation: ociEventRemediation,
			Type:        "logging", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates:   func(a asset.Asset) bool { return ociEventMissing(a, "4.12") },
			Conclusive: ociEventConclusive("4.12"),
		},
		Check{
			ID: "oci-cloud-guard-problem-events-missing", Title: "No Events rule notifies on every Cloud Guard problem event",
			Description: "No rule in the root compartment of the Cloud Guard reporting region watches problem detected, dismissed and remediated events together (CIS OCI 4.15). Rules in other regions do not receive Cloud Guard events. Apart from the region, a rule qualifies as for the other event controls: enabled, no condition beyond the event type, and sending to a topic with an active subscription.",
			Remediation: "In the Cloud Guard reporting region, create an Events rule in the root compartment for the Cloud Guard problem detected, dismissed and remediated events with a Notifications action pointing at a topic that has an active subscription.",
			Type:        "logging", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates:   ociCloudGuardEventsMissing,
			Conclusive: ociCloudGuardEventsConclusive,
		},
		Check{
			ID: "oci-no-local-login-notification", Title: "No Events rule notifies on local user sign-ins",
			Description: "No rule watches the interactive login event (CIS OCI 4.18). " + ociEventRuleQualifier,
			Remediation: ociEventRemediation,
			Type:        "logging", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates:   func(a asset.Asset) bool { return ociEventMissing(a, "4.18") },
			Conclusive: ociEventConclusive("4.18"),
		},
	}
}
