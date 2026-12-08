package checks

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func TestOCIBucketAccessModes(t *testing.T) {
	check, ok := Default().ByID("oci-bucket-public-read")
	require.True(t, ok)
	for mode, want := range map[string]bool{"ObjectRead": true, "ObjectReadWithoutList": true, "NoPublicAccess": false, "": false, "Unknown": false} {
		t.Run(mode, func(t *testing.T) {
			require.Equal(t, want, check.Violates(asset.Asset{Metadata: map[string]string{"public_access_type": mode}}))
		})
	}
}

const (
	worldSSH  = `[{"protocol":"6","source":"0.0.0.0/0","source_type":"CIDR_BLOCK","min":22,"max":22,"valid":true}]`
	worldRDP  = `[{"protocol":"6","source":"::/0","source_type":"CIDR_BLOCK","min":3389,"max":3389,"valid":true}]`
	worldAll  = `[{"protocol":"all","source":"0.0.0.0/0","source_type":"CIDR_BLOCK","min":1,"max":65535,"valid":true}]`
	vcnOnly   = `[{"protocol":"6","source":"10.0.0.0/16","source_type":"CIDR_BLOCK","min":22,"max":22,"valid":true}]`
	worldICMP = `[{"protocol":"1","source":"0.0.0.0/0","source_type":"CIDR_BLOCK","min":1,"max":65535,"valid":true}]`

	egressAll    = `[{"protocol":"all","destination":"0.0.0.0/0","destination_type":"CIDR_BLOCK"}]`
	egressAll6   = `[{"protocol":"all","destination":"::/0","destination_type":"CIDR_BLOCK"}]`
	egressTCP    = `[{"protocol":"6","destination":"0.0.0.0/0","destination_type":"CIDR_BLOCK"}]`
	egressICMP   = `[{"protocol":"1","destination":"0.0.0.0/0","destination_type":"CIDR_BLOCK"}]`
	egressVCN    = `[{"protocol":"all","destination":"10.0.0.0/16","destination_type":"CIDR_BLOCK"}]`
	egressOracle = `[{"protocol":"all","destination":"all-fra-services-in-oracle-services-network","destination_type":"SERVICE_CIDR_BLOCK"}]`
)

// Every OCI check states the three cases: the observed violation fires, the
// observed compliant state is silent, and an unread setting is silent.
func TestOCIChecksNeverFireOnAbsentData(t *testing.T) {
	none := map[string]string{}
	runAbsentDataRows(t, []absentDataRow{
		{name: "oci-iam-non-admin-manage-all-resources", check: mustCheck(t, "oci-iam-non-admin-manage-all-resources"),
			violating: map[string]string{"all_resources_manage_principals": "Ops"}, compliant: map[string]string{"all_resources_manage_principals": ""}, unknown: none},
		{name: "oci-iam-admins-can-modify-tenancy-admins", check: mustCheck(t, "oci-iam-admins-can-modify-tenancy-admins"),
			violating: map[string]string{"admin_group_update_principals": "IAM"}, compliant: map[string]string{"admin_group_update_principals": ""}, unknown: none},
		{name: "oci-iam-password-too-short", check: mustCheck(t, "oci-iam-password-too-short"),
			violating: map[string]string{"password_min_length": "13"}, compliant: map[string]string{"password_min_length": "14"}, unknown: map[string]string{"password_min_length": "n/a"}},
		{name: "oci-iam-password-no-numeric-or-special", check: mustCheck(t, "oci-iam-password-no-numeric-or-special"),
			violating: map[string]string{"password_numeric_or_special_required": "false"}, compliant: map[string]string{"password_numeric_or_special_required": "true"}, unknown: none},
		{name: "oci-user-no-mfa", check: mustCheck(t, "oci-user-no-mfa"),
			violating: map[string]string{"local": "true", "console_password": "true", "mfa_activated": "false"},
			compliant: map[string]string{"local": "true", "console_password": "true", "mfa_activated": "true"}, unknown: map[string]string{"local": "true", "console_password": "true"}},
		{name: "oci-user-api-key-old", check: mustCheck(t, "oci-user-api-key-old"),
			violating: map[string]string{"api_key_overdue": "true"}, compliant: map[string]string{"api_key_overdue": "false"}, unknown: none},
		{name: "oci-user-secret-key-old", check: mustCheck(t, "oci-user-secret-key-old"),
			violating: map[string]string{"secret_key_overdue": "true"}, compliant: map[string]string{"secret_key_overdue": "false"}, unknown: none},
		{name: "oci-user-auth-token-old", check: mustCheck(t, "oci-user-auth-token-old"),
			violating: map[string]string{"auth_token_overdue": "true"}, compliant: map[string]string{"auth_token_overdue": "false"}, unknown: none},
		{name: "oci-admin-user-api-key", check: mustCheck(t, "oci-admin-user-api-key"),
			violating: map[string]string{"tenancy_admin": "true", "api_key_count": "1"}, compliant: map[string]string{"tenancy_admin": "true", "api_key_count": "0"},
			unknown: map[string]string{"api_key_count": "1"}},
		{name: "oci-user-multiple-api-keys", check: mustCheck(t, "oci-user-multiple-api-keys"),
			violating: map[string]string{"api_key_count": "2"}, compliant: map[string]string{"api_key_count": "1"}, unknown: none},
		{name: "oci-security-list-ssh-open-internet", check: mustCheck(t, "oci-security-list-ssh-open-internet"),
			violating: map[string]string{"ingress": worldSSH}, compliant: map[string]string{"ingress": vcnOnly}, unknown: none},
		{name: "oci-security-list-rdp-open-internet", check: mustCheck(t, "oci-security-list-rdp-open-internet"),
			violating: map[string]string{"ingress": worldRDP}, compliant: map[string]string{"ingress": worldSSH}, unknown: map[string]string{"ingress": "{broken"}},
		{name: "oci-nsg-ssh-open-internet", check: mustCheck(t, "oci-nsg-ssh-open-internet"),
			violating: map[string]string{"ingress": worldAll}, compliant: map[string]string{"ingress": "[]"}, unknown: none},
		{name: "oci-nsg-rdp-open-internet", check: mustCheck(t, "oci-nsg-rdp-open-internet"),
			violating: map[string]string{"ingress": worldAll}, compliant: map[string]string{"ingress": worldICMP}, unknown: none},
		{name: "oci-default-security-list-open", check: mustCheck(t, "oci-default-security-list-open"),
			violating: map[string]string{"is_default": "true", "ingress": worldSSH, "egress": egressTCP}, compliant: map[string]string{"is_default": "true", "ingress": worldICMP, "egress": egressTCP},
			unknown: map[string]string{"ingress": worldSSH, "egress": egressTCP}},
		{name: "oci-instance-legacy-imds", check: mustCheck(t, "oci-instance-legacy-imds"),
			violating: map[string]string{"legacy_imds_disabled": "false"}, compliant: map[string]string{"legacy_imds_disabled": "true"}, unknown: none},
		{name: "oci-instance-secure-boot-disabled", check: mustCheck(t, "oci-instance-secure-boot-disabled"),
			violating: map[string]string{"secure_boot_enabled": "false"}, compliant: map[string]string{"secure_boot_enabled": "true"}, unknown: none},
		{name: "oci-instance-no-in-transit-encryption", check: mustCheck(t, "oci-instance-no-in-transit-encryption"),
			violating: map[string]string{"in_transit_encryption_enabled": "false"}, compliant: map[string]string{"in_transit_encryption_enabled": "true"}, unknown: none},
		{name: "oci-bucket-no-cmk", check: mustCheck(t, "oci-bucket-no-cmk"),
			violating: map[string]string{"kms_key_configured": "false"}, compliant: map[string]string{"kms_key_configured": "true"}, unknown: none},
		{name: "oci-bucket-versioning-disabled", check: mustCheck(t, "oci-bucket-versioning-disabled"),
			violating: map[string]string{"versioning": "Suspended"}, compliant: map[string]string{"versioning": "Enabled"}, unknown: none},
		{name: "oci-block-volume-no-cmk", check: mustCheck(t, "oci-block-volume-no-cmk"),
			violating: map[string]string{"cmk_encrypted": "false"}, compliant: map[string]string{"cmk_encrypted": "true"}, unknown: none},
		{name: "oci-boot-volume-no-cmk", check: mustCheck(t, "oci-boot-volume-no-cmk"),
			violating: map[string]string{"cmk_encrypted": "false"}, compliant: map[string]string{"cmk_encrypted": "true"}, unknown: none},
		{name: "oci-file-system-no-cmk", check: mustCheck(t, "oci-file-system-no-cmk"),
			violating: map[string]string{"cmk_encrypted": "false"}, compliant: map[string]string{"cmk_encrypted": "true"}, unknown: none},
		{name: "oci-no-non-root-compartment", check: mustCheck(t, "oci-no-non-root-compartment"),
			violating: map[string]string{"non_root_compartment_count": "0"}, compliant: map[string]string{"non_root_compartment_count": "1"}, unknown: none},
		{name: "oci-resources-in-root-compartment", check: mustCheck(t, "oci-resources-in-root-compartment"),
			violating: map[string]string{"root_compartment_resource_count": "3"}, compliant: map[string]string{"root_compartment_resource_count": "0"}, unknown: none},
		{name: "oci-no-default-tags", check: mustCheck(t, "oci-no-default-tags"),
			violating: map[string]string{"tag_default_principal_name_count": "0"}, compliant: map[string]string{"tag_default_principal_name_count": "2"}, unknown: none},
		{name: "oci-cloud-guard-problem-events-missing", check: mustCheck(t, "oci-cloud-guard-problem-events-missing"),
			violating: map[string]string{"cloud_guard_event_types": "com.oraclecloud.cloudguard.problemdetected", "cloud_guard_event_unconfirmed_types": ""},
			compliant: map[string]string{"cloud_guard_event_types": strings.Join(ociCloudGuardEvents, ","), "cloud_guard_event_unconfirmed_types": ""}, unknown: none},
		{name: "oci-no-notification-subscription", check: mustCheck(t, "oci-no-notification-subscription"),
			violating: map[string]string{"active_subscription_count": "0"}, compliant: map[string]string{"active_subscription_count": "1"}, unknown: none},
		{name: "oci-subnet-no-flow-logs", check: mustCheck(t, "oci-subnet-no-flow-logs"),
			violating: map[string]string{"flow_logs_enabled": "false"}, compliant: map[string]string{"flow_logs_enabled": "true"}, unknown: none},
		{name: "oci-cloud-guard-disabled", check: mustCheck(t, "oci-cloud-guard-disabled"),
			violating: map[string]string{"cloud_guard_status": "DISABLED"}, compliant: map[string]string{"cloud_guard_status": "ENABLED"}, unknown: none},
		{name: "oci-kms-key-not-rotated", check: mustCheck(t, "oci-kms-key-not-rotated"),
			violating: map[string]string{"auto_rotation_interval_days": "0", "current_version_overdue": "true"},
			compliant: map[string]string{"auto_rotation_interval_days": "0", "current_version_overdue": "false"}, unknown: map[string]string{"current_version_overdue": "true"}},
		{name: "oci-bucket-no-write-logging", check: mustCheck(t, "oci-bucket-no-write-logging"),
			violating: map[string]string{"write_logging_enabled": "false"}, compliant: map[string]string{"write_logging_enabled": "true"}, unknown: none},
	})
}

func mustCheck(t *testing.T, id string) Check {
	t.Helper()
	c, ok := Default().ByID(id)
	require.True(t, ok, id)
	return c
}

// An unread setting must also keep the lifecycle reconcile from closing an
// open finding as fixed: the check is not evaluable until the key is read.
func TestOCIChecksAreNotEvaluableWithoutEvidence(t *testing.T) {
	for _, c := range Default().All() {
		if c.Provider != asset.ProviderOCI || c.ID == "oci-bucket-public-read" {
			continue
		}
		a := asset.Asset{ID: "x", Type: c.AssetType, Provider: c.Provider, Metadata: map[string]string{}}
		require.Falsef(t, c.Evaluable(a), "%s reads silence as an observation", c.ID)
	}
}

func allOCIEventTypes() string {
	var all []string
	for _, row := range ociRequiredEvents {
		all = append(all, row.alternatives[0]...)
	}
	return strings.Join(all, ",")
}

func TestOCIIngressRules(t *testing.T) {
	tests := []struct {
		name    string
		ingress string
		port    int
		want    bool
	}{
		{"ssh from anywhere", worldSSH, 22, true},
		{"ssh rule does not open rdp", worldSSH, 3389, false},
		{"ipv6 world", worldRDP, 3389, true},
		{"all protocols cover every port", worldAll, 22, true},
		{"icmp is not a port", worldICMP, 22, false},
		{"source inside the vcn", vcnOnly, 22, false},
		{"invalid nsg rule is ignored", `[{"protocol":"6","source":"0.0.0.0/0","source_type":"CIDR_BLOCK","min":22,"max":22,"valid":false}]`, 22, false},
		{"service source is not the internet", `[{"protocol":"6","source":"all-services","source_type":"SERVICE_CIDR_BLOCK","min":22,"max":22,"valid":true}]`, 22, false},
		{"port range", `[{"protocol":"6","source":"0.0.0.0/0","source_type":"CIDR_BLOCK","min":20,"max":25,"valid":true}]`, 22, true},
		{"empty", `[]`, 22, false},
		{"unreadable", `nope`, 22, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, ociWorldIngress(asset.Asset{Metadata: map[string]string{"ingress": tt.ingress}}, tt.port))
		})
	}
	t.Run("an unreadable rule list is not evaluable", func(t *testing.T) {
		c := mustCheck(t, "oci-security-list-ssh-open-internet")
		require.False(t, c.Evaluable(asset.Asset{Provider: asset.ProviderOCI, Type: "oci_security_list", Metadata: map[string]string{"ingress": "{broken"}}))
		require.True(t, c.Evaluable(asset.Asset{Provider: asset.ProviderOCI, Type: "oci_security_list", Metadata: map[string]string{"ingress": "[]"}}))
	})
	t.Run("a non-default list is never the default list", func(t *testing.T) {
		require.False(t, ociDefaultListOpen(asset.Asset{Metadata: map[string]string{"is_default": "false", "ingress": worldSSH}}))
	})
	t.Run("default list with only world icmp and vcn rules is clean", func(t *testing.T) {
		require.False(t, ociDefaultListOpen(asset.Asset{Metadata: map[string]string{"is_default": "true", "ingress": vcnOnly}}))
	})
}

func TestOCIMissingEventControls(t *testing.T) {
	watching := func(controls ...string) string {
		var types []string
		for _, row := range ociRequiredEvents {
			for _, c := range controls {
				if row.control == c {
					types = append(types, row.alternatives[0]...)
				}
			}
		}
		return strings.Join(types, ",")
	}
	all := []string{"4.3", "4.4", "4.5", "4.6", "4.7", "4.8", "4.9", "4.10", "4.11", "4.12", "4.18"}
	without := func(controls ...string) []string {
		var out []string
		for _, c := range all {
			if !slices.Contains(controls, c) {
				out = append(out, c)
			}
		}
		return out
	}
	const identity = "com.oraclecloud.identitycontrolplane."
	idp := func(names ...string) string {
		var types []string
		for _, n := range names {
			types = append(types, identity+n+"idpgroupmapping")
		}
		return strings.Join(types, ",")
	}
	tests := []struct {
		name    string
		types   string
		present bool
		want    []string
	}{
		{name: "not read", present: false},
		{name: "everything watched", types: allOCIEventTypes(), present: true},
		{name: "nothing watched", types: "", present: true, want: all},
		{name: "partial coverage of a control is missing", types: identity + "creategroup", present: true, want: all},
		{name: "one control watched", types: watching("4.6"), present: true, want: without("4.6")},
		{name: "wildcards cover their prefix", types: "com.oraclecloud.virtualnetwork.*," + watching("4.3", "4.4", "4.5", "4.6", "4.7", "4.18") + ",com.oraclecloud.natgateway.*,com.oraclecloud.servicegateway.*", present: true},
		{name: "a rule with no event type covers everything", types: "*", present: true},
		{name: "wildcard in the middle", types: "com.oraclecloud.*.createvcn,com.oraclecloud.*.deletevcn,com.oraclecloud.*.updatevcn", present: true, want: without("4.8")},
		{name: "wildcard at the start", types: "*.createvcn,*.deletevcn,*.updatevcn", present: true, want: without("4.8")},
		{name: "wildcard on the verb", types: "com.oraclecloud.virtualnetwork.*vcn", present: true, want: without("4.8")},
		{name: "wildcard that matches nothing", types: "com.oraclecloud.dns.*", present: true, want: all},
		{name: "wildcard before a dot-suffix form", types: "com.oraclecloud.virtualnetwork.createvcn.*,com.oraclecloud.virtualnetwork.deletevcn.*,com.oraclecloud.virtualnetwork.updatevcn.*", present: true, want: without("4.8")},
		{name: "idp mapping with the current names", types: idp("add", "remove", "update"), present: true, want: without("4.4")},
		{name: "idp mapping with the legacy names", types: idp("create", "delete", "update"), present: true, want: without("4.4")},
		{name: "idp mapping needs update", types: idp("add", "remove"), present: true, want: all},
		{name: "idp mapping does not mix add with delete", types: idp("add", "delete"), present: true, want: all},
		{name: "network gateways in their own namespaces", types: watching("4.12"), present: true, want: without("4.12")},
		{name: "nat events under the virtualnetwork namespace do not count", types: strings.ReplaceAll(watching("4.12"), "com.oraclecloud.natgateway.", "com.oraclecloud.virtualnetwork."), present: true, want: all},
		{name: "service gateway attach and detach are required", types: strings.NewReplacer("com.oraclecloud.servicegateway.attachserviceid", "x", "com.oraclecloud.servicegateway.detachserviceid", "y").Replace(watching("4.12")), present: true, want: all},
		{name: "local user sign-in", types: watching("4.18"), present: true, want: without("4.18")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			md := map[string]string{}
			if tt.present {
				md["event_notification_types"], md["event_notification_unconfirmed_types"] = tt.types, ""
			}
			require.Equal(t, tt.want, ociMissingControls(asset.Asset{Metadata: md}))
		})
	}
	t.Run("each control has its own check that looks only at its own types", func(t *testing.T) {
		for _, row := range ociRequiredEvents {
			id := ociEventCheckIDs[row.control]
			c := mustCheck(t, id)
			only := asset.Asset{Metadata: map[string]string{"event_notification_types": watching(row.control), "event_notification_unconfirmed_types": ""}}
			require.False(t, c.Violates(only), id)
			for _, other := range ociRequiredEvents {
				if other.control == row.control {
					continue
				}
				require.True(t, mustCheck(t, ociEventCheckIDs[other.control]).Violates(only), "%s fires without %s's rule", ociEventCheckIDs[other.control], row.control)
			}
		}
	})
}

// ociEventCheckIDs maps each control to its check.
var ociEventCheckIDs = map[string]string{
	"4.3": "oci-no-idp-change-notification", "4.4": "oci-no-idp-group-mapping-notification", "4.5": "oci-no-group-change-notification",
	"4.6": "oci-no-policy-change-notification", "4.7": "oci-no-user-change-notification", "4.8": "oci-no-vcn-change-notification",
	"4.9": "oci-no-route-table-change-notification", "4.10": "oci-no-security-list-change-notification", "4.11": "oci-no-nsg-change-notification",
	"4.12": "oci-no-network-gateway-change-notification", "4.18": "oci-no-local-login-notification",
}

// ociMissingControls lists the controls whose event check fires.
func ociMissingControls(a asset.Asset) []string {
	var missing []string
	for _, row := range ociRequiredEvents {
		if ociEventMissing(a, row.control) {
			missing = append(missing, row.control)
		}
	}
	return missing
}

func TestOCIEventChecksAreNotEvaluableWhenDeliveryIsUnknown(t *testing.T) {
	const idp = ociIdentityEvents + "createidentityprovider," + ociIdentityEvents + "deleteidentityprovider," + ociIdentityEvents + "updateidentityprovider"
	tests := []struct {
		name                   string
		confirmed, unconfirmed string
		fires, evaluable       bool
	}{
		{"confirmed rule", idp, "", false, true},
		{"nothing at all", "", "", true, true},
		{"only an unconfirmed rule could meet it", "", idp, false, false},
		{"unconfirmed rule for another control", "", ociIdentityEvents + "creategroup", true, true},
		{"confirmed and unconfirmed together complete it", ociIdentityEvents + "createidentityprovider", ociIdentityEvents + "deleteidentityprovider," + ociIdentityEvents + "updateidentityprovider", false, false},
	}
	c := mustCheck(t, "oci-no-idp-change-notification")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := asset.Asset{Provider: asset.ProviderOCI, Type: ociTenancyType, Metadata: map[string]string{"event_notification_types": tt.confirmed, "event_notification_unconfirmed_types": tt.unconfirmed}}
			require.Equal(t, tt.fires, c.Violates(a))
			require.Equal(t, tt.evaluable, c.Evaluable(a))
		})
	}
	t.Run("either key unread is unknown", func(t *testing.T) {
		a := asset.Asset{Provider: asset.ProviderOCI, Type: ociTenancyType, Metadata: map[string]string{"event_notification_types": ""}}
		require.False(t, c.Violates(a))
		require.False(t, c.Evaluable(a))
	})
	cg := mustCheck(t, "oci-cloud-guard-problem-events-missing")
	all := strings.Join(ociCloudGuardEvents, ",")
	a := asset.Asset{Provider: asset.ProviderOCI, Type: ociTenancyType, Metadata: map[string]string{"cloud_guard_event_types": "", "cloud_guard_event_unconfirmed_types": all}}
	require.False(t, cg.Violates(a))
	require.False(t, cg.Evaluable(a), "a Cloud Guard rule whose topic is unconfirmed leaves 4.15 unknown")
}

func TestOCIEventChecksMustMatchEveryControl(t *testing.T) {
	for _, row := range ociRequiredEvents {
		_, ok := Default().ByID(ociEventCheckIDs[row.control])
		require.True(t, ok, row.control)
	}
	_, ok := Default().ByID("oci-event-notifications-missing")
	require.False(t, ok, "the combined check is gone: one missing control must not fail every mapped control")
}

func TestOCIGlobMatch(t *testing.T) {
	tests := []struct {
		pattern, s string
		want       bool
	}{
		{"abc", "abc", true},
		{"abc", "abd", false},
		{"*", "", true},
		{"*", "anything.at.all", true},
		{"a*", "abc", true},
		{"*c", "abc", true},
		{"a*c", "abc", true},
		{"a*c", "ac", true},
		{"a*c", "abd", false},
		{"a*b*c", "aXbYc", true},
		{"a*b*c", "aXcYb", false},
		{"**", "x", true},
		{"a**c", "abc", true},
		{"*a", "ba", true},
		{"*a", "ab", false},
		{"a*", "", false},
		{"", "", true},
		{"", "a", false},
		{"*ab*ab*", "xxabxxab", true},
		{"*aab", "aaab", true},
	}
	for _, tt := range tests {
		t.Run(tt.pattern+"~"+tt.s, func(t *testing.T) {
			require.Equal(t, tt.want, ociGlobMatch(tt.pattern, tt.s))
		})
	}
	t.Run("a hostile pattern stays linear", func(t *testing.T) {
		require.False(t, ociGlobMatch(strings.Repeat("a*", 120)+"b", strings.Repeat("a", 4000)))
	})
	t.Run("an oversized pattern is ignored", func(t *testing.T) {
		long := strings.Repeat("a", maxEventPattern) + "*"
		require.False(t, ociEventWatched(map[string]bool{long: true}, "com.oraclecloud.x"))
		require.True(t, ociEventWatched(map[string]bool{"*": true}, "com.oraclecloud.x"))
	})
}

func TestOCICloudGuardEventsMissing(t *testing.T) {
	const prefix = "com.oraclecloud.cloudguard."
	tests := []struct {
		name  string
		types string
		set   bool
		want  bool
	}{
		{"reporting region rules not read", "", false, false},
		{"all three events", prefix + "problemdetected," + prefix + "problemdismissed," + prefix + "problemremediated", true, false},
		{"detected only", prefix + "problemdetected", true, true},
		{"detected and dismissed", prefix + "problemdetected," + prefix + "problemdismissed", true, true},
		{"no rules in the reporting region", "", true, true},
		{"wildcard for the service", prefix + "*", true, false},
		{"rule with no event type", "*", true, false},
		{"middle wildcard", "com.oraclecloud.cloudguard.problem*ted", true, true},
		{"wildcard over the three names", prefix + "problem*", true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			md := map[string]string{}
			if tt.set {
				md["cloud_guard_event_types"], md["cloud_guard_event_unconfirmed_types"] = tt.types, ""
			}
			require.Equal(t, tt.want, ociCloudGuardEventsMissing(asset.Asset{Metadata: md}))
		})
	}
}

func TestOCIKeyRotation(t *testing.T) {
	c := mustCheck(t, "oci-kms-key-not-rotated")
	tests := []struct {
		name              string
		interval, overdue string
		violates, known   bool
	}{
		{"auto rotation within a year", "90", "true", false, true},
		{"auto rotation at one year", "365", "true", false, true},
		{"auto rotation slower than a year and an old version", "730", "true", true, true},
		{"recent manual rotation", "0", "false", false, true},
		{"never rotated", "0", "true", true, true},
		{"age unreadable", "0", "", false, false},
		{"interval unreadable", "", "true", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			md := map[string]string{}
			if tt.interval != "" {
				md["auto_rotation_interval_days"] = tt.interval
			}
			if tt.overdue != "" {
				md["current_version_overdue"] = tt.overdue
			}
			a := asset.Asset{Type: "oci_kms_key", Provider: asset.ProviderOCI, Metadata: md}
			require.Equal(t, tt.violates, c.Violates(a))
			require.Equal(t, tt.known, c.Evaluable(a) || c.Violates(a))
		})
	}
}

func TestOCIUserMFA(t *testing.T) {
	c := mustCheck(t, "oci-user-no-mfa")
	tests := []struct {
		name string
		md   map[string]string
		want bool
	}{
		{"local user without MFA", map[string]string{"local": "true", "console_password": "true", "mfa_activated": "false"}, true},
		{"federated user with the console capability and no MFA", map[string]string{"local": "false", "console_password": "true", "mfa_activated": "false"}, true},
		{"no console password", map[string]string{"local": "true", "console_password": "false", "mfa_activated": "false"}, false},
		{"MFA active", map[string]string{"local": "true", "console_password": "true", "mfa_activated": "true"}, false},
		{"console capability unread", map[string]string{"mfa_activated": "false"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, c.Violates(asset.Asset{Metadata: tt.md}))
		})
	}
	require.False(t, c.Evaluable(asset.Asset{Provider: asset.ProviderOCI, Type: "oci_user", Metadata: map[string]string{"mfa_activated": "false"}}))
}

func TestOCIDefaultSecurityListEgress(t *testing.T) {
	c := mustCheck(t, "oci-default-security-list-open")
	list := func(ingress, egress string) asset.Asset {
		md := map[string]string{"is_default": "true"}
		if ingress != "" {
			md["ingress"] = ingress
		}
		if egress != "" {
			md["egress"] = egress
		}
		return asset.Asset{Provider: asset.ProviderOCI, Type: "oci_security_list", Metadata: md}
	}
	tests := []struct {
		name              string
		ingress, egress   string
		violates, evaluab bool
	}{
		{"all-protocol egress to the internet", "[]", egressAll, true, true},
		{"all-protocol egress to the IPv6 internet", "[]", egressAll6, true, true},
		{"single-protocol egress is not evaluated", "[]", egressTCP, false, true},
		{"icmp egress", "[]", egressICMP, false, true},
		{"egress inside the VCN", "[]", egressVCN, false, true},
		{"egress to Oracle services", "[]", egressOracle, false, true},
		{"no egress rules", "[]", "[]", false, true},
		{"clean ingress and clean egress", worldICMP, egressVCN, false, true},
		{"world ingress with unread egress still fires", worldSSH, "", true, false},
		{"clean ingress with unread egress is unknown", "[]", "", false, false},
		{"unread ingress with world egress still fires", "", egressAll, true, false},
		{"unreadable egress is unknown", "[]", "{broken", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := list(tt.ingress, tt.egress)
			require.Equal(t, tt.violates, c.Violates(a))
			require.Equal(t, tt.evaluab, c.Evaluable(a))
		})
	}
	t.Run("a non-default list's egress is never evaluated", func(t *testing.T) {
		a := list("[]", egressAll)
		a.Metadata["is_default"] = "false"
		require.False(t, c.Violates(a))
	})
}
