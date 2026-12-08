package oci

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/oracle/oci-go-sdk/v65/core"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
)

func byID(t *testing.T, assets []asset.Asset, id string) asset.Asset {
	t.Helper()
	for _, a := range assets {
		if a.ID == id {
			return a
		}
	}
	t.Fatalf("asset %s not collected", id)
	return asset.Asset{}
}

func TestStoragePosture(t *testing.T) {
	cfg := testConfig(t)
	vol := func(id, state, kms string) string {
		if kms != "" {
			kms = `,"kmsKeyId":"` + kms + `"`
		}
		return `{"id":"` + id + `","compartmentId":"comp","lifecycleState":"` + state + `"` + kms + `}`
	}
	srv := serve(t,
		ok("/bootVolumes", "["+vol("boot1", "AVAILABLE", "key")+","+vol("boot2", "TERMINATED", "")+"]"),
		ok("/volumes", "["+vol("vol1", "AVAILABLE", "")+","+vol("vol2", "AVAILABLE", "key")+"]"),
		ok("/fileSystems", "["+vol("fs1", "ACTIVE", "")+"]"),
		ok("/availabilityDomains", `[{"name":"AD-1"}]`),
		denied("/vcns"), denied("/subnets"), denied("/securityLists"), denied("/networkSecurityGroups"), denied("/vaults"), denied("/logGroups"))
	c := fakeClients(t, cfg, srv)
	var res collect.Result
	var ev scopeEvidence
	require.NoError(t, readPosture(context.Background(), cfg, c, &res, &ev))
	require.True(t, res.Partial, "the denied families are reported partial")
	for id, want := range map[string]string{"vol1": "false", "vol2": "true", "boot1": "true", "fs1": "false"} {
		require.Equal(t, want, byID(t, res.Assets, id).Metadata["cmk_encrypted"], id)
	}
	for _, a := range res.Assets {
		require.NotEqual(t, "boot2", a.ID, "terminated boot volumes are not inventory")
	}
	require.Equal(t, "oci_boot_volume", byID(t, res.Assets, "boot1").Type)
	require.Contains(t, res.OCITerminal, collect.TerminalAsset{ID: "boot2", AssetType: "oci_boot_volume", Region: "eu-frankfurt-1"}, "Oracle's own TERMINATED listing is the proof")
}

func TestStorageFamiliesFailClosed(t *testing.T) {
	cfg := testConfig(t)
	c := fakeClients(t, cfg, serve(t, denied("/volumes"), denied("/bootVolumes"), denied("/fileSystems"), denied("/availabilityDomains")))
	ctx := context.Background()
	_, _, err := volumePage(ctx, cfg, c.block, nil)
	require.Error(t, err)
	_, err = availabilityDomains(ctx, c.identity, "tenant")
	require.Error(t, err)
	_, _, err = bootVolumePage(ctx, cfg, c.block, "AD-1", nil)
	require.Error(t, err)
	_, _, err = fileSystemPage(ctx, cfg, c.files, "AD-1", nil)
	require.Error(t, err)

	empty := fakeClients(t, cfg, serve(t, ok("/volumes", "[]")))
	rows, _, err := volumePage(ctx, cfg, empty.block, nil)
	require.NoError(t, err)
	require.Empty(t, rows)
}

func TestNetworkPosture(t *testing.T) {
	cfg := testConfig(t)
	srv := serve(t,
		ok("/networkSecurityGroups/nsg1/securityRules", `[
			{"direction":"INGRESS","protocol":"6","source":"0.0.0.0/0","sourceType":"CIDR_BLOCK","isValid":true,"tcpOptions":{"destinationPortRange":{"min":3389,"max":3389}}},
			{"direction":"INGRESS","protocol":"all","source":"::/0","sourceType":"CIDR_BLOCK","isValid":false},
			{"direction":"EGRESS","protocol":"all","destination":"0.0.0.0/0","destinationType":"CIDR_BLOCK"}]`),
		ok("/networkSecurityGroups", `[{"id":"nsg1","compartmentId":"comp","lifecycleState":"AVAILABLE"}]`),
		ok("/securityLists", `[{"id":"sl-default","compartmentId":"comp","lifecycleState":"AVAILABLE","ingressSecurityRules":[
			{"protocol":"6","source":"0.0.0.0/0","sourceType":"CIDR_BLOCK","tcpOptions":{"destinationPortRange":{"min":22,"max":22}}},
			{"protocol":"1","source":"10.0.0.0/16","sourceType":"CIDR_BLOCK"}],"egressSecurityRules":[
			{"protocol":"all","destination":"0.0.0.0/0","destinationType":"CIDR_BLOCK"},
			{"protocol":"6","destination":"all-fra-services-in-oracle-services-network","destinationType":"SERVICE_CIDR_BLOCK"}]},
			{"id":"sl-other","compartmentId":"comp","lifecycleState":"AVAILABLE","ingressSecurityRules":[],"egressSecurityRules":[]},
			{"id":"sl-gone","compartmentId":"comp","lifecycleState":"TERMINATED","ingressSecurityRules":[],"egressSecurityRules":[]}]`),
		ok("/vcns", `[{"id":"vcn1","defaultSecurityListId":"sl-default","lifecycleState":"AVAILABLE"},{"id":"vcn2","defaultSecurityListId":"sl-d2","lifecycleState":"TERMINATED"}]`),
		ok("/subnets", `[{"id":"sub1","compartmentId":"comp","vcnId":"vcn1","lifecycleState":"AVAILABLE","displayName":"web"}]`))
	c := fakeClients(t, cfg, srv)
	ctx := context.Background()

	inv, err := readVCNs(ctx, cfg, c.net)
	require.NoError(t, err)
	require.Equal(t, map[string]bool{"sl-default": true, "sl-d2": true}, inv.defaultLists)
	require.Equal(t, 1, inv.count, "a terminated VCN is not counted")

	lists, _, err := securityListPage(ctx, cfg, c.net, inv.defaultLists, nil)
	require.NoError(t, err)
	require.Len(t, lists, 3)
	require.Equal(t, "TERMINATED", lists[2].Metadata["lifecycle_state"], "a terminated list is returned for the terminal split")
	require.Equal(t, "true", lists[0].Metadata["is_default"])
	require.JSONEq(t, `[{"protocol":"6","source":"0.0.0.0/0","source_type":"CIDR_BLOCK","min":22,"max":22,"valid":true},{"protocol":"1","source":"10.0.0.0/16","source_type":"CIDR_BLOCK","min":1,"max":65535,"valid":true}]`, lists[0].Metadata["ingress"])
	require.JSONEq(t, `[{"protocol":"all","destination":"0.0.0.0/0","destination_type":"CIDR_BLOCK"},{"protocol":"6","destination":"all-fra-services-in-oracle-services-network","destination_type":"SERVICE_CIDR_BLOCK"}]`, lists[0].Metadata["egress"])
	require.Equal(t, "false", lists[1].Metadata["is_default"])
	require.JSONEq(t, `[]`, lists[1].Metadata["ingress"])
	require.JSONEq(t, `[]`, lists[1].Metadata["egress"])

	unknownDefault, _, err := securityListPage(ctx, cfg, c.net, nil, nil)
	require.NoError(t, err)
	require.NotContains(t, unknownDefault[0].Metadata, "is_default", "a failed VCN read must not read as not-default")

	groups, _, err := groupPage(ctx, cfg, c.net, nil)
	require.NoError(t, err)
	require.Len(t, groups, 1)
	require.JSONEq(t, `[{"protocol":"6","source":"0.0.0.0/0","source_type":"CIDR_BLOCK","min":3389,"max":3389,"valid":true},{"protocol":"all","source":"::/0","source_type":"CIDR_BLOCK","min":1,"max":65535,"valid":false}]`, groups[0].Metadata["ingress"])

	subnets, _, err := subnetPage(ctx, cfg, c.net, nil)
	require.NoError(t, err)
	require.Equal(t, "oci_subnet", subnets[0].Type)
	require.Equal(t, "vcn1", subnets[0].Metadata["vcn_id"])

	t.Run("a security list without egress rules is not a list with none", func(t *testing.T) {
		c := fakeClients(t, cfg, serve(t, ok("/securityLists", `[{"id":"sl","compartmentId":"comp","lifecycleState":"AVAILABLE","ingressSecurityRules":[]}]`)))
		_, _, err := securityListPage(ctx, cfg, c.net, nil, nil)
		require.Error(t, err)
	})
	t.Run("a subnet without a VCN fails the family", func(t *testing.T) {
		c := fakeClients(t, cfg, serve(t, ok("/subnets", `[{"id":"sub1","compartmentId":"comp","lifecycleState":"AVAILABLE"}]`)))
		_, _, err := subnetPage(ctx, cfg, c.net, nil)
		require.Error(t, err)
	})
}

func TestNetworkPostureFailures(t *testing.T) {
	cfg := testConfig(t)
	ctx := context.Background()
	c := fakeClients(t, cfg, serve(t, denied("/vcns"), denied("/securityLists"), denied("/subnets"), denied("/networkSecurityGroups")))
	_, err := readVCNs(ctx, cfg, c.net)
	require.Error(t, err)
	_, _, err = securityListPage(ctx, cfg, c.net, nil, nil)
	require.Error(t, err)
	_, _, err = subnetPage(ctx, cfg, c.net, nil)
	require.Error(t, err)
	_, _, err = groupPage(ctx, cfg, c.net, nil)
	require.Error(t, err)

	// A group whose rules are denied fails the family instead of carrying no rules.
	c = fakeClients(t, cfg, serve(t,
		denied("/securityRules"),
		ok("/networkSecurityGroups", `[{"id":"nsg1","compartmentId":"comp","lifecycleState":"AVAILABLE"}]`)))
	_, _, err = groupPage(ctx, cfg, c.net, nil)
	require.Error(t, err)

	c = fakeClients(t, cfg, serve(t, ok("/networkSecurityGroups", "[]"), ok("/vcns", "[]")))
	groups, _, err := groupPage(ctx, cfg, c.net, nil)
	require.NoError(t, err)
	require.Empty(t, groups)
	inv, err := readVCNs(ctx, cfg, c.net)
	require.NoError(t, err)
	require.Empty(t, inv.defaultLists)
	require.Zero(t, inv.count)
}

func TestKeyRotationEvidence(t *testing.T) {
	cfg := testConfig(t)
	ctx := context.Background()
	endpoints := map[string][]string{"eu-frankfurt-1": {"https://vault"}}
	routes := func(extra ...route) []route {
		return append(extra,
			ok("/keys/key1/keyVersions/v-current", `{"id":"v-current","timeCreated":"2026-01-01T00:00:00Z"}`),
			ok("/keys/key1/keyVersions", `[{"id":"v-newer","timeCreated":"2026-05-01T00:00:00Z"}]`),
			ok("/keys/key1", `{"id":"key1","lifecycleState":"ENABLED","currentKeyVersion":"v-current","isAutoRotationEnabled":true,"autoKeyRotationDetails":{"rotationIntervalInDays":90}}`),
			ok("/keys", `[{"id":"key1","lifecycleState":"ENABLED","protectionMode":"HSM"},{"id":"key2","lifecycleState":"DISABLED"},{"id":"key3","lifecycleState":"ENABLED","protectionMode":"EXTERNAL"},{"id":"key4","lifecycleState":"DELETED"}]`))
	}
	c := fakeClients(t, cfg, serve(t, routes()...))
	res, partial := readKeysAcrossScopes(ctx, cfg, c.mgmt, endpoints, []string{"comp"}, testNow)
	require.False(t, partial)
	require.Len(t, res.Assets, 1, "disabled and externally protected keys are not read")
	keys := res.Assets
	require.Equal(t, "90", keys[0].Metadata["auto_rotation_interval_days"])
	require.Equal(t, "151", keys[0].Metadata["current_version_age_days"], "ages the version the key is using, not the newest listed one")
	require.Equal(t, "false", keys[0].Metadata["current_version_overdue"])
	require.Equal(t, []collect.TerminalAsset{{ID: "key4", AssetType: "oci_kms_key", Region: "eu-frankfurt-1"}}, res.OCITerminal, "a deleted key is terminal proof")

	for name, rs := range map[string][]route{
		"key list denied":    {denied("/keys")},
		"version denied":     routes(denied("/keyVersions/v-current")),
		"no current version": routes(ok("/keys/key1", `{"id":"key1","lifecycleState":"ENABLED"}`)),
		"undated version":    routes(ok("/keyVersions/v-current", `{"id":"v-current"}`)),
	} {
		t.Run(name, func(t *testing.T) {
			c := fakeClients(t, cfg, serve(t, rs...))
			res, partial := readKeysAcrossScopes(ctx, cfg, c.mgmt, endpoints, []string{"comp"}, testNow)
			require.True(t, partial)
			require.Empty(t, res.Assets)
		})
	}

	t.Run("no vaults means no keys and no partial", func(t *testing.T) {
		res, partial := readKeysAcrossScopes(ctx, cfg, c.mgmt, nil, []string{"comp"}, testNow)
		require.False(t, partial)
		require.Empty(t, res.Assets)
	})
}

func TestKeyInAnotherCompartmentThanItsVault(t *testing.T) {
	cfg := testConfig(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/keyVersions/"):
			_, _ = w.Write([]byte(`{"id":"v","timeCreated":"2025-01-01T00:00:00Z"}`))
		case strings.HasSuffix(r.URL.Path, "/keys/kid"):
			_, _ = w.Write([]byte(`{"id":"kid","lifecycleState":"ENABLED","currentKeyVersion":"v"}`))
		case strings.HasSuffix(r.URL.Path, "/keys") && r.URL.Query().Get("compartmentId") == "child":
			_, _ = w.Write([]byte(`[{"id":"kid","lifecycleState":"ENABLED"}]`))
		case strings.HasSuffix(r.URL.Path, "/keys") && r.URL.Query().Get("compartmentId") == "broken":
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"code":"NotAuthorized","message":"denied"}`))
		case strings.HasSuffix(r.URL.Path, "/keys"):
			_, _ = w.Write([]byte(`[]`))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)
	c := fakeClients(t, cfg, srv)
	endpoints := map[string][]string{"eu-frankfurt-1": {"https://vault"}}

	res, partial := readKeysAcrossScopes(context.Background(), cfg, c.mgmt, endpoints, []string{"comp", "child"}, testNow)
	require.False(t, partial)
	require.Len(t, res.Assets, 1)
	require.Equal(t, "kid", res.Assets[0].ID)
	require.Equal(t, "child", res.Assets[0].Metadata["compartment_id"], "the key keeps the compartment it lives in")
	require.Equal(t, "true", res.Assets[0].Metadata["current_version_overdue"])

	res, partial = readKeysAcrossScopes(context.Background(), cfg, c.mgmt, endpoints, []string{"comp", "child", "broken"}, testNow)
	require.True(t, partial, "one unreadable compartment makes the key read partial")
	require.Len(t, res.Assets, 1, "the keys of the readable compartments are kept")
}

func TestKeyOverdueIsExact(t *testing.T) {
	cfg := testConfig(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	for name, tt := range map[string]struct {
		age     time.Duration
		days    string
		overdue string
	}{
		"exactly 365 days":  {365 * 24 * time.Hour, "365", "false"},
		"365 days and 23 h": {365*24*time.Hour + 23*time.Hour, "365", "true"},
		"366 days":          {366 * 24 * time.Hour, "366", "true"},
	} {
		t.Run(name, func(t *testing.T) {
			created := now.Add(-tt.age).Format(time.RFC3339)
			c := fakeClients(t, cfg, serve(t,
				ok("/keys/k/keyVersions/v", `{"id":"v","timeCreated":"`+created+`"}`),
				ok("/keys/k", `{"id":"k","lifecycleState":"ENABLED","currentKeyVersion":"v"}`),
				ok("/keys", `[{"id":"k","lifecycleState":"ENABLED"}]`)))
			res, partial := readKeysAcrossScopes(context.Background(), cfg, c.mgmt, map[string][]string{"r": {"https://vault"}}, []string{"comp"}, now)
			require.False(t, partial)
			require.Equal(t, tt.days, res.Assets[0].Metadata["current_version_age_days"])
			require.Equal(t, tt.overdue, res.Assets[0].Metadata["current_version_overdue"])
		})
	}
}

func TestVaultEndpoints(t *testing.T) {
	cfg := testConfig(t)
	c := fakeClients(t, cfg, serve(t, ok("/vaults", `[{"id":"v1","lifecycleState":"ACTIVE","managementEndpoint":"https://vault"},{"id":"v2","lifecycleState":"DELETED"}]`)))
	eps, err := readVaultEndpoints(context.Background(), cfg, c.vaults)
	require.NoError(t, err)
	require.Equal(t, []string{"https://vault"}, eps)
	for name, rs := range map[string][]route{
		"denied":              {denied("/vaults")},
		"no management point": {ok("/vaults", `[{"id":"v1","lifecycleState":"ACTIVE"}]`)},
	} {
		t.Run(name, func(t *testing.T) {
			c := fakeClients(t, cfg, serve(t, rs...))
			_, err := readVaultEndpoints(context.Background(), cfg, c.vaults)
			require.Error(t, err)
		})
	}
}

func TestInstancePosture(t *testing.T) {
	yes, no := true, false
	tests := []struct {
		name string
		in   core.Instance
		want map[string]string
	}{
		{name: "nothing reported", in: core.Instance{}, want: map[string]string{}},
		{name: "all enabled", in: core.Instance{
			InstanceOptions: &core.InstanceOptions{AreLegacyImdsEndpointsDisabled: &yes},
			PlatformConfig:  core.AmdVmPlatformConfig{IsSecureBootEnabled: &yes},
			LaunchOptions:   &core.LaunchOptions{IsPvEncryptionInTransitEnabled: &yes}},
			want: map[string]string{"legacy_imds_disabled": "true", "secure_boot_enabled": "true", "in_transit_encryption_enabled": "true"}},
		{name: "all disabled", in: core.Instance{
			InstanceOptions: &core.InstanceOptions{AreLegacyImdsEndpointsDisabled: &no},
			PlatformConfig:  core.IntelVmPlatformConfig{IsSecureBootEnabled: &no},
			LaunchOptions:   &core.LaunchOptions{IsPvEncryptionInTransitEnabled: &no}},
			want: map[string]string{"legacy_imds_disabled": "false", "secure_boot_enabled": "false", "in_transit_encryption_enabled": "false"}},
		{name: "current field false, deprecated unset", in: core.Instance{LaunchOptions: &core.LaunchOptions{IsEncryptionInTransitEnabled: &no}},
			want: map[string]string{"in_transit_encryption_enabled": "false"}},
		{name: "current field wins over the deprecated one", in: core.Instance{LaunchOptions: &core.LaunchOptions{IsEncryptionInTransitEnabled: &yes, IsPvEncryptionInTransitEnabled: &no}},
			want: map[string]string{"in_transit_encryption_enabled": "true"}},
		{name: "deprecated field alone is the fallback", in: core.Instance{LaunchOptions: &core.LaunchOptions{IsPvEncryptionInTransitEnabled: &no}},
			want: map[string]string{"in_transit_encryption_enabled": "false"}},
		{name: "unset fields stay absent", in: core.Instance{
			InstanceOptions: &core.InstanceOptions{}, PlatformConfig: core.AmdVmPlatformConfig{}, LaunchOptions: &core.LaunchOptions{}}, want: map[string]string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			meta := map[string]string{}
			instancePosture(tt.in, meta)
			require.Equal(t, tt.want, meta)
		})
	}
}

func TestTerminatedResourcesAreProofNotInventory(t *testing.T) {
	cfg := testConfig(t)
	srv := serve(t,
		ok("/networkSecurityGroups", `[{"id":"nsg-gone","compartmentId":"comp","lifecycleState":"TERMINATED"},{"id":"nsg-ending","compartmentId":"comp","lifecycleState":"TERMINATING"}]`),
		ok("/securityLists", `[{"id":"sl-gone","compartmentId":"comp","lifecycleState":"TERMINATED"}]`),
		ok("/subnets", `[{"id":"sub-gone","compartmentId":"comp","lifecycleState":"TERMINATED"}]`),
		ok("/vcns", `[]`),
		ok("/fileSystems", `[{"id":"fs-gone","compartmentId":"comp","lifecycleState":"DELETED"},{"id":"fs-ending","compartmentId":"comp","lifecycleState":"DELETING"}]`),
		ok("/volumes", `[{"id":"vol-gone","compartmentId":"comp","lifecycleState":"TERMINATED"},{"id":"vol-ending","compartmentId":"comp","lifecycleState":"TERMINATING"}]`),
		ok("/bootVolumes", `[]`), ok("/availabilityDomains", `[{"name":"AD-1"}]`),
		ok("/vaults", `[]`), ok("/logGroups", `[]`))
	c := fakeClients(t, cfg, srv)
	var res collect.Result
	var ev scopeEvidence
	require.NoError(t, readPosture(context.Background(), cfg, c, &res, &ev))
	require.False(t, res.Partial)
	require.Empty(t, res.Assets, "terminated and terminating rows are not inventory")
	require.ElementsMatch(t, []collect.TerminalAsset{
		{ID: "nsg-gone", AssetType: "oci_network_security_group", Region: "eu-frankfurt-1"},
		{ID: "sl-gone", AssetType: "oci_security_list", Region: "eu-frankfurt-1"},
		{ID: "sub-gone", AssetType: "oci_subnet", Region: "eu-frankfurt-1"},
		{ID: "fs-gone", AssetType: "oci_file_system", Region: "eu-frankfurt-1"},
		{ID: "vol-gone", AssetType: "oci_block_volume", Region: "eu-frankfurt-1"},
	}, res.OCITerminal, "only Oracle's final state is proof; a terminating row is neither")
}
