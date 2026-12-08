package oci

import (
	"context"
	"fmt"
	"testing"

	"github.com/oracle/oci-go-sdk/v65/cloudguard"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
)

func logAssets() []asset.Asset {
	return []asset.Asset{
		{ID: "b1", Name: "logged", Type: "oci_bucket", Region: "r1", Metadata: map[string]string{}},
		{ID: "b2", Name: "unlogged", Type: "oci_bucket", Region: "r1", Metadata: map[string]string{}},
		{ID: "s1", Name: "sub", Type: "oci_subnet", Region: "r1", Metadata: map[string]string{}},
		{ID: "i1", Name: "vm", Type: "oci_instance", Region: "r1", Metadata: map[string]string{}},
	}
}

func TestSinkAnnotatesLogsOnlyWhenTheRegionWasRead(t *testing.T) {
	read := scopeEvidence{logsRead: true, logs: []string{logKey("r1", "objectstorage", "write", "logged"), logKey("r1", "flowlogs", "all", "s1")}}
	empty := scopeEvidence{logsRead: true}
	tests := []struct {
		name                  string
		complete              bool
		scopes                []scopeEvidence
		failed                bool
		bucketLogged, bucket2 string
		subnet                string
	}{
		{name: "tenancy-wide and fully read", complete: true, scopes: []scopeEvidence{read, empty}, bucketLogged: "true", bucket2: "false", subnet: "true"},
		{name: "a log read failed: absence is unknown", complete: true, scopes: []scopeEvidence{read, {}}, bucketLogged: "true", bucket2: "", subnet: "true"},
		{name: "a scope failed outright", complete: true, scopes: []scopeEvidence{read}, failed: true, bucketLogged: "true", bucket2: "", subnet: "true"},
		{name: "single scope proves only presence", complete: false, scopes: []scopeEvidence{read}, bucketLogged: "true", bucket2: "", subnet: "true"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sink := newEvidenceSink("tenant", 1, 2, tt.complete)
			for i, ev := range tt.scopes {
				sink.add("r1", fmt.Sprintf("c%d", i), collect.Result{}, ev, nil)
			}
			if tt.failed {
				sink.add("r1", "c1", collect.Result{}, scopeEvidence{}, fmt.Errorf("denied"))
			}
			assets := logAssets()
			sink.annotate(assets)
			require.Equal(t, tt.bucketLogged, assets[0].Metadata["write_logging_enabled"])
			require.Equal(t, tt.bucket2, assets[1].Metadata["write_logging_enabled"])
			require.Equal(t, tt.subnet, assets[2].Metadata["flow_logs_enabled"])
			require.Empty(t, assets[3].Metadata, "other asset types are not annotated")
		})
	}
}

func TestSinkTenancyMeta(t *testing.T) {
	root := func(ev scopeEvidence, partial bool) (collect.Result, scopeEvidence) {
		return collect.Result{Partial: partial}, ev
	}
	t.Run("every region read", func(t *testing.T) {
		sink := newEvidenceSink("tenant", 2, 1, true)
		for _, region := range []string{"r1", "r2"} {
			res, ev := root(scopeEvidence{eventsRead: true, eventRules: []eventRule{{types: []string{"b", "a"}, topics: []string{"t"}}}, subsRead: true, subscriptions: 1, subTopics: []string{"t"}}, false)
			sink.add(region, "tenant", res, ev, nil)
		}
		meta := sink.tenancyMeta()
		require.Equal(t, "a,b", meta["event_notification_types"])
		require.Equal(t, "2", meta["active_subscription_count"])
		require.Empty(t, meta["event_notification_unconfirmed_types"])
		require.True(t, sink.rootClean())
	})
	t.Run("a region unread leaves the absence facts unknown", func(t *testing.T) {
		sink := newEvidenceSink("tenant", 2, 1, true)
		sink.add("r1", "tenant", collect.Result{}, scopeEvidence{eventsRead: true, eventRules: []eventRule{{types: []string{"a"}, topics: []string{"t"}}}, subsRead: true}, nil)
		sink.add("r2", "tenant", collect.Result{}, scopeEvidence{}, fmt.Errorf("denied"))
		meta := sink.tenancyMeta()
		require.NotContains(t, meta, "event_notification_types")
		require.NotContains(t, meta, "active_subscription_count")
		require.False(t, sink.rootClean())
	})
	t.Run("a subscription proves presence even when a region is unread", func(t *testing.T) {
		sink := newEvidenceSink("tenant", 2, 1, true)
		sink.add("r1", "tenant", collect.Result{}, scopeEvidence{subsRead: true, subscriptions: 3}, nil)
		sink.add("r2", "tenant", collect.Result{}, scopeEvidence{}, fmt.Errorf("denied"))
		require.Equal(t, "3", sink.tenancyMeta()["active_subscription_count"])
	})
	t.Run("a partial root scope is not clean", func(t *testing.T) {
		sink := newEvidenceSink("tenant", 1, 1, true)
		sink.add("r1", "tenant", collect.Result{Partial: true}, scopeEvidence{}, nil)
		require.False(t, sink.rootClean())
	})
}

func TestRootResourceCount(t *testing.T) {
	root := map[string]string{"compartment_id": "tenant"}
	assets := []asset.Asset{
		{Type: "oci_bucket", Metadata: root},
		{Type: "oci_instance", Metadata: map[string]string{"compartment_id": "child"}},
		{Type: "oci_user", Metadata: map[string]string{}},
		{Type: "oci_boot_volume", Metadata: root}, {Type: "oci_block_volume", Metadata: root}, {Type: "oci_file_system", Metadata: root},
		// Families CIS 6.2 does not count.
		{Type: "oci_subnet", Metadata: root}, {Type: "oci_security_list", Metadata: root}, {Type: "oci_network_security_group", Metadata: root},
		{Type: "oci_kms_key", Metadata: root}, {Type: "oci_oke_cluster", Metadata: root},
	}
	t.Run("counts the CIS families and the VCNs of the root scopes", func(t *testing.T) {
		sink := newEvidenceSink("tenant", 2, 2, true)
		sink.add("r1", "tenant", collect.Result{}, scopeEvidence{vcnsRead: true, vcns: 2}, nil)
		sink.add("r2", "tenant", collect.Result{}, scopeEvidence{vcnsRead: true, vcns: 1}, nil)
		sink.add("r1", "child", collect.Result{}, scopeEvidence{vcnsRead: true, vcns: 5}, nil)
		require.Equal(t, 4+3, sink.rootResourceCount(assets))
	})
	t.Run("nothing", func(t *testing.T) {
		require.Zero(t, newEvidenceSink("tenant", 1, 1, true).rootResourceCount(nil))
	})
}

func TestSinkAnnotatesSubnetFlowLogsByVCN(t *testing.T) {
	subnet := func() []asset.Asset {
		return []asset.Asset{{ID: "s1", Type: "oci_subnet", Region: "r1", Metadata: map[string]string{"vcn_id": "v1"}}}
	}
	tests := []struct {
		name string
		logs []string
		want string
	}{
		{"log on the subnet, category all", []string{logKey("r1", "flowlogs", "all", "s1")}, "true"},
		{"log on the subnet, category subnet", []string{logKey("r1", "flowlogs", "subnet", "s1")}, "true"},
		{"log on the VCN, category vcn", []string{logKey("r1", "flowlogs", "vcn", "v1")}, "true"},
		{"log on the VCN, category all", []string{logKey("r1", "flowlogs", "all", "v1")}, "true"},
		{"log on another VCN", []string{logKey("r1", "flowlogs", "vcn", "v2")}, "false"},
		{"VNIC-level log does not cover the subnet", []string{logKey("r1", "flowlogs", "vnic", "s1"), logKey("r1", "flowlogs", "vnic", "v1")}, "false"},
		{"VCN log in another region", []string{logKey("r2", "flowlogs", "vcn", "v1")}, "false"},
		{"another service log on the VCN", []string{logKey("r1", "objectstorage", "vcn", "v1")}, "false"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sink := newEvidenceSink("tenant", 1, 1, true)
			sink.add("r1", "tenant", collect.Result{}, scopeEvidence{logsRead: true, logs: tt.logs}, nil)
			assets := subnet()
			sink.annotate(assets)
			require.Equal(t, tt.want, assets[0].Metadata["flow_logs_enabled"])
		})
	}
	t.Run("an unread log scope leaves absence unknown", func(t *testing.T) {
		sink := newEvidenceSink("tenant", 1, 2, true)
		sink.add("r1", "tenant", collect.Result{}, scopeEvidence{logsRead: true}, nil)
		assets := subnet()
		sink.annotate(assets)
		require.NotContains(t, assets[0].Metadata, "flow_logs_enabled")
	})
}

func TestSinkSubscriptionsNeedEveryScope(t *testing.T) {
	t.Run("a subscription in a child compartment counts", func(t *testing.T) {
		sink := newEvidenceSink("tenant", 1, 2, true)
		sink.add("r1", "tenant", collect.Result{}, scopeEvidence{subsRead: true}, nil)
		sink.add("r1", "child", collect.Result{}, scopeEvidence{subsRead: true, subscriptions: 1}, nil)
		require.Equal(t, "1", sink.tenancyMeta()["active_subscription_count"])
	})
	t.Run("none anywhere is written only when every scope was read", func(t *testing.T) {
		sink := newEvidenceSink("tenant", 1, 2, true)
		sink.add("r1", "tenant", collect.Result{}, scopeEvidence{subsRead: true}, nil)
		require.NotContains(t, sink.tenancyMeta(), "active_subscription_count")
		sink.add("r1", "child", collect.Result{}, scopeEvidence{subsRead: true}, nil)
		require.Equal(t, "0", sink.tenancyMeta()["active_subscription_count"])
	})
	t.Run("an unreadable child compartment leaves none unknown", func(t *testing.T) {
		sink := newEvidenceSink("tenant", 1, 2, true)
		sink.add("r1", "tenant", collect.Result{}, scopeEvidence{subsRead: true}, nil)
		sink.add("r1", "child", collect.Result{}, scopeEvidence{}, nil)
		require.NotContains(t, sink.tenancyMeta(), "active_subscription_count")
	})
}

func TestReadTenancy(t *testing.T) {
	cfg := testConfig(t)
	cfg["discovery_mode"] = "tenancy"
	cfg["compartment_id"] = "tenant"
	identityRoutes := []route{
		ok("/groups", `[{"id":"g-admin","name":"Administrators","lifecycleState":"ACTIVE"}]`),
		ok("/policies", `[{"lifecycleState":"ACTIVE","statements":["Allow group Ops to manage all-resources in tenancy"]}]`),
		ok("/authenticationPolicies", `{"passwordPolicy":{"minimumPasswordLength":14}}`),
		ok("/tagDefaults", `[{"id":"t","lifecycleState":"ACTIVE","value":"${iam.principal.name}"}]`),
		ok("/userGroupMemberships", `[{"userId":"u1","lifecycleState":"ACTIVE"}]`),
		ok("/users/u1/apiKeys", "[]"), ok("/users/u1/customerSecretKeys", "[]"), ok("/users/u1/authTokens", "[]"),
		ok("/users", `[{"id":"u1","name":"root","lifecycleState":"ACTIVE","isMfaActivated":true,"capabilities":{"canUseConsolePassword":true}}]`),
		ok("/configuration", `{"status":"ENABLED","reportingRegion":"eu-frankfurt-1"}`),
	}
	sinkFor := func() *evidenceSink {
		s := newEvidenceSink("tenant", 1, 3, true)
		s.add("eu-frankfurt-1", "tenant", collect.Result{Assets: []asset.Asset{{Type: "oci_bucket", Metadata: map[string]string{"compartment_id": "tenant"}}}},
			scopeEvidence{eventsRead: true, eventRules: []eventRule{{types: []string{"x"}, topics: []string{"t"}}}, subsRead: true, subscriptions: 1, subTopics: []string{"t"}}, nil)
		return s
	}
	read := func(t *testing.T, routes []route) collect.Result {
		t.Helper()
		srv := serve(t, routes...)
		c := fakeClients(t, cfg, srv)
		cg, err := cloudguard.NewCloudGuardClientWithConfigurationProvider(testProvider(t, cfg))
		require.NoError(t, err)
		cg.Host, cg.HTTPClient = srv.URL, srv.Client()
		sink := sinkFor()
		res := collect.Result{Assets: []asset.Asset{{Type: "oci_bucket", Metadata: map[string]string{"compartment_id": "tenant"}}}}
		readTenancy(context.Background(), cfg, c.identity, cg, sink, &res, 3, testNow)
		return res
	}
	tenancy := func(t *testing.T, res collect.Result) asset.Asset {
		t.Helper()
		return byID(t, res.Assets, "tenant")
	}

	t.Run("complete", func(t *testing.T) {
		res := read(t, identityRoutes)
		require.False(t, res.Partial)
		meta := tenancy(t, res).Metadata
		require.Equal(t, "oci_tenancy", tenancy(t, res).Type)
		for k, v := range map[string]string{"non_root_compartment_count": "2", "all_resources_manage_principals": "Ops", "admin_group_update_principals": "Ops",
			"password_min_length": "14", "tag_default_principal_name_count": "1", "cloud_guard_status": "ENABLED", "event_notification_types": "x",
			"cloud_guard_event_types": "x", "active_subscription_count": "1", "root_compartment_resource_count": "1"} {
			require.Equal(t, v, meta[k], k)
		}
		user := byID(t, res.Assets, "u1")
		require.Equal(t, "true", user.Metadata["tenancy_admin"])
	})
	t.Run("every denied read leaves its keys absent and the sync partial", func(t *testing.T) {
		res := read(t, []route{denied("/groups"), denied("/policies"), denied("/authenticationPolicies"), denied("/tagDefaults"), denied("/configuration"), denied("/userGroupMemberships"), denied("/users")})
		require.True(t, res.Partial)
		meta := tenancy(t, res).Metadata
		for _, k := range []string{"all_resources_manage_principals", "admin_group_update_principals", "password_min_length", "tag_default_principal_name_count", "cloud_guard_status", "cloud_guard_event_types"} {
			require.NotContains(t, meta, k)
		}
		require.Equal(t, "2", meta["non_root_compartment_count"])
	})
	t.Run("Cloud Guard evidence", func(t *testing.T) {
		notFound := route{contains: "/configuration", status: 404, body: `{"code":"NotAuthorizedOrNotFound","message":"missing"}`}
		tests := []struct {
			name          string
			cg            route
			status        string
			eventTypes    string
			eventsPresent bool
			partial       bool
		}{
			{name: "read in the reporting region", cg: ok("/configuration", `{"status":"ENABLED","reportingRegion":"eu-frankfurt-1"}`), status: "ENABLED", eventTypes: "x", eventsPresent: true},
			{name: "403 leaves status and events unknown", cg: denied("/configuration"), partial: true},
			{name: "404 leaves status and events unknown", cg: notFound, partial: true},
			{name: "reporting region whose rules were not read", cg: ok("/configuration", `{"status":"ENABLED","reportingRegion":"us-ashburn-1"}`), status: "ENABLED"},
			{name: "no reporting region", cg: ok("/configuration", `{"status":"DISABLED"}`), status: "DISABLED"},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				res := read(t, append([]route{tt.cg}, identityRoutes...))
				require.Equal(t, tt.partial, res.Partial)
				meta := tenancy(t, res).Metadata
				got, present := meta["cloud_guard_status"]
				require.Equal(t, tt.status != "", present)
				require.Equal(t, tt.status, got)
				types, present := meta["cloud_guard_event_types"]
				require.Equal(t, tt.eventsPresent, present)
				require.Equal(t, tt.eventTypes, types)
			})
		}
	})
	t.Run("a failed membership read leaves tenancy_admin unknown", func(t *testing.T) {
		routes := append([]route{denied("/userGroupMemberships")}, identityRoutes...)
		res := read(t, routes)
		require.True(t, res.Partial)
		require.NotContains(t, byID(t, res.Assets, "u1").Metadata, "tenancy_admin")
	})
}

func TestSinkEventRulesNeedASubscribedTopic(t *testing.T) {
	rule := func(topic string, types ...string) []eventRule {
		return []eventRule{{types: types, topics: []string{topic}}}
	}
	subs := func(topics ...string) scopeEvidence {
		return scopeEvidence{subsRead: true, subscriptions: len(topics), subTopics: topics}
	}
	t.Run("a rule on a topic with an active subscription is confirmed", func(t *testing.T) {
		sink := newEvidenceSink("tenant", 1, 2, true)
		sink.add("r1", "tenant", collect.Result{}, scopeEvidence{eventsRead: true, eventRules: rule("t", "a")}, nil)
		sink.add("r1", "tenant", collect.Result{}, subs(), nil)
		sink.add("r1", "child", collect.Result{}, subs("t"), nil)
		meta := sink.tenancyMeta()
		require.Equal(t, "a", meta["event_notification_types"])
		require.Empty(t, meta["event_notification_unconfirmed_types"])
	})
	t.Run("a rule on a topic nobody subscribes to is dropped once every scope was read", func(t *testing.T) {
		sink := newEvidenceSink("tenant", 1, 2, true)
		sink.add("r1", "tenant", collect.Result{}, scopeEvidence{eventsRead: true, eventRules: rule("t", "a"), subsRead: true}, nil)
		sink.add("r1", "child", collect.Result{}, subs("other"), nil)
		meta := sink.tenancyMeta()
		require.Empty(t, meta["event_notification_types"])
		require.Empty(t, meta["event_notification_unconfirmed_types"])
		require.Contains(t, meta, "event_notification_types")
	})
	t.Run("an unread subscription scope makes the rule unknown", func(t *testing.T) {
		sink := newEvidenceSink("tenant", 1, 2, true)
		sink.add("r1", "tenant", collect.Result{}, scopeEvidence{eventsRead: true, eventRules: rule("t", "a"), subsRead: true}, nil)
		sink.add("r1", "child", collect.Result{}, scopeEvidence{}, nil)
		meta := sink.tenancyMeta()
		require.Empty(t, meta["event_notification_types"])
		require.Equal(t, "a", meta["event_notification_unconfirmed_types"])
	})
	t.Run("a confirmed rule is not also unconfirmed", func(t *testing.T) {
		sink := newEvidenceSink("tenant", 1, 2, true)
		sink.add("r1", "tenant", collect.Result{}, scopeEvidence{eventsRead: true, eventRules: append(rule("t", "a"), rule("u", "b")...), subsRead: true, subscriptions: 1, subTopics: []string{"t"}}, nil)
		sink.add("r1", "child", collect.Result{}, scopeEvidence{}, nil)
		meta := sink.tenancyMeta()
		require.Equal(t, "a", meta["event_notification_types"])
		require.Equal(t, "b", meta["event_notification_unconfirmed_types"])
	})
	t.Run("Cloud Guard events use the reporting region's rules", func(t *testing.T) {
		sink := newEvidenceSink("tenant", 2, 1, true)
		sink.add("r1", "tenant", collect.Result{}, scopeEvidence{eventsRead: true, eventRules: rule("t", "x"), subsRead: true, subscriptions: 1, subTopics: []string{"t"}}, nil)
		sink.add("r2", "tenant", collect.Result{}, scopeEvidence{eventsRead: true, eventRules: rule("t", "y"), subsRead: true}, nil)
		confirmed, unconfirmed, ok := sink.cloudGuardEvents("r1")
		require.True(t, ok)
		require.Equal(t, "x", confirmed)
		require.Empty(t, unconfirmed)
		confirmed, _, ok = sink.cloudGuardEvents("r2")
		require.True(t, ok)
		require.Equal(t, "y", confirmed, "the topic is subscribed in the other region's read")
		_, _, ok = sink.cloudGuardEvents("r3")
		require.False(t, ok)
	})
}
