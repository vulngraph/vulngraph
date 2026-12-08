package oci

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConditionEventTypes(t *testing.T) {
	tests := []struct {
		name, condition string
		want            []string
		ok              bool
	}{
		{name: "list", condition: `{"eventType":["com.oraclecloud.identitycontrolplane.CreateGroup","com.oraclecloud.virtualnetwork.createvcn.end"]}`,
			want: []string{"com.oraclecloud.identitycontrolplane.creategroup", "com.oraclecloud.virtualnetwork.createvcn"}, ok: true},
		{name: "single string", condition: `{"eventType":"com.oraclecloud.cloudguard.problemdetected"}`, want: []string{"com.oraclecloud.cloudguard.problemdetected"}, ok: true},
		{name: "empty data filter", condition: `{"eventType":["a"],"data":{}}`, want: []string{"a"}, ok: true},
		{name: "data filter narrows the rule", condition: `{"eventType":["a"],"data":{"compartmentId":"c"}}`},
		{name: "no event type matches every event", condition: `{}`, want: []string{"*"}, ok: true},
		{name: "match-all with an event id constraint", condition: `{"eventType":["*"],"eventID":["one-event"]}`},
		{name: "event type with a source constraint", condition: `{"eventType":["a"],"source":["x"]}`},
		{name: "event type with a version constraint", condition: `{"eventType":["a"],"eventTypeVersion":"2.0"}`},
		{name: "no event type but an event id", condition: `{"eventID":["one-event"]}`},
		{name: "unknown constraint with a value", condition: `{"eventType":["a"],"cloudEventsVersion":"0.1"}`},
		{name: "empty extra fields constrain nothing", condition: `{"eventType":["a"],"source":[],"eventID":null,"data":{}}`, want: []string{"a"}, ok: true},
		{name: "no event type and an empty data filter", condition: `{"data":{}}`, want: []string{"*"}, ok: true},
		{name: "no event type but a data filter", condition: `{"data":{"compartmentId":"c"}}`},
		{name: "wildcards are kept for the matcher", condition: `{"eventType":["com.oraclecloud.*.createvcn","*vcn","com.oraclecloud.virtualnetwork.*"]}`,
			want: []string{"com.oraclecloud.*.createvcn", "*vcn", "com.oraclecloud.virtualnetwork.*"}, ok: true},
		{name: "empty list", condition: `{"eventType":[]}`},
		{name: "oversized pattern", condition: `{"eventType":["` + strings.Repeat("a", maxEventPattern+1) + `"]}`},
		{name: "not json", condition: `nope`},
		{name: "json null", condition: `null`},
		{name: "wrong type", condition: `{"eventType":5}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := conditionEventTypes(tt.condition)
			require.Equal(t, tt.ok, ok)
			require.Equal(t, tt.want, got)
		})
	}
}

func ruleRow(t *testing.T, id, state string, enabled bool, condition string) string {
	t.Helper()
	cond, err := json.Marshal(condition)
	require.NoError(t, err)
	b, err := json.Marshal(enabled)
	require.NoError(t, err)
	return `{"id":"` + id + `","lifecycleState":"` + state + `","isEnabled":` + string(b) + `,"condition":` + string(cond) + `}`
}

func TestReadEventRules(t *testing.T) {
	cfg := testConfig(t)
	ons := `{"actions":{"actions":[{"actionType":"ONS","isEnabled":true,"lifecycleState":"ACTIVE","topicId":"t"}]}}`
	ctx := context.Background()
	t.Run("only enabled, unfiltered rules with a live notification count", func(t *testing.T) {
		c := fakeClients(t, cfg, serve(t,
			ok("/rules/good", ons),
			ok("/rules/nonotify", `{"actions":{"actions":[{"actionType":"OSS","isEnabled":true,"lifecycleState":"ACTIVE","streamId":"s"}]}}`),
			ok("/rules/offaction", `{"actions":{"actions":[{"actionType":"ONS","isEnabled":false,"lifecycleState":"ACTIVE","topicId":"t"}]}}`),
			ok("/rules", "["+
				ruleRow(t, "good", "ACTIVE", true, `{"eventType":["com.oraclecloud.identitycontrolplane.createpolicy.end"]}`)+","+
				ruleRow(t, "nonotify", "ACTIVE", true, `{"eventType":["x.stream"]}`)+","+
				ruleRow(t, "offaction", "ACTIVE", true, `{"eventType":["x.offaction"]}`)+","+
				ruleRow(t, "disabled", "ACTIVE", false, `{"eventType":["x.disabled"]}`)+","+
				ruleRow(t, "inactive", "INACTIVE", true, `{"eventType":["x.inactive"]}`)+","+
				ruleRow(t, "narrow", "ACTIVE", true, `{"eventType":["x.narrow"],"data":{"resourceName":"r"}}`)+"]")))
		rules, err := readEventRules(ctx, c.events, "tenant")
		require.NoError(t, err)
		require.Equal(t, []eventRule{{types: []string{"com.oraclecloud.identitycontrolplane.createpolicy"}, topics: []string{"t"}}}, rules)
	})
	t.Run("a rule without an enabled topic action keeps no topic", func(t *testing.T) {
		c := fakeClients(t, cfg, serve(t,
			ok("/rules/two", `{"actions":{"actions":[{"actionType":"ONS","isEnabled":true,"lifecycleState":"ACTIVE","topicId":"t1"},{"actionType":"ONS","isEnabled":false,"lifecycleState":"ACTIVE","topicId":"t2"},{"actionType":"ONS","isEnabled":true,"lifecycleState":"ACTIVE","topicId":"t3"},{"actionType":"ONS","isEnabled":true,"lifecycleState":"ACTIVE"}]}}`),
			ok("/rules", "["+ruleRow(t, "two", "ACTIVE", true, `{"eventType":["a"]}`)+"]")))
		rules, err := readEventRules(ctx, c.events, "tenant")
		require.NoError(t, err)
		require.Equal(t, []eventRule{{types: []string{"a"}, topics: []string{"t1", "t3"}}}, rules)
	})
	t.Run("no rules is an observation", func(t *testing.T) {
		c := fakeClients(t, cfg, serve(t, ok("/rules", "[]")))
		rules, err := readEventRules(ctx, c.events, "tenant")
		require.NoError(t, err)
		require.Empty(t, rules)
	})
	t.Run("denied list and denied rule read", func(t *testing.T) {
		c := fakeClients(t, cfg, serve(t, denied("/rules")))
		_, err := readEventRules(ctx, c.events, "tenant")
		require.Error(t, err)
		c = fakeClients(t, cfg, serve(t, denied("/rules/good"), ok("/rules", "["+ruleRow(t, "good", "ACTIVE", true, `{"eventType":["a"]}`)+"]")))
		_, err = readEventRules(ctx, c.events, "tenant")
		require.Error(t, err)
	})
}

func TestReadSubscriptions(t *testing.T) {
	cfg := testConfig(t)
	ctx := context.Background()
	c := fakeClients(t, cfg, serve(t, ok("/subscriptions", `[{"lifecycleState":"ACTIVE","topicId":"t1"},{"lifecycleState":"PENDING","topicId":"t2"},{"lifecycleState":"ACTIVE","topicId":"t3"}]`)))
	subs, err := readSubscriptions(ctx, c.subs, "tenant")
	require.NoError(t, err)
	require.Equal(t, subscriptions{count: 2, topics: []string{"t1", "t3"}}, subs, "a pending subscription does not count and its topic is not confirmed")

	c = fakeClients(t, cfg, serve(t, ok("/subscriptions", "[]")))
	subs, err = readSubscriptions(ctx, c.subs, "tenant")
	require.NoError(t, err)
	require.Zero(t, subs.count)

	c = fakeClients(t, cfg, serve(t, denied("/subscriptions")))
	_, err = readSubscriptions(ctx, c.subs, "tenant")
	require.Error(t, err)
}

func TestReadLogs(t *testing.T) {
	cfg := testConfig(t)
	ctx := context.Background()
	logRow := func(enabled, service, category, resource string) string {
		return `{"id":"l","isEnabled":` + enabled + `,"configuration":{"source":{"sourceType":"OCISERVICE","service":"` + service + `","category":"` + category + `","resource":"` + resource + `"}}}`
	}
	c := fakeClients(t, cfg, serve(t,
		ok("/logGroups/lg1/logs", "["+logRow("true", "flowlogs", "all", "subnet1")+","+logRow("false", "flowlogs", "all", "subnet2")+","+logRow("true", "objectstorage", "write", "bucket1")+"]"),
		ok("/logGroups", `[{"id":"lg1"}]`)))
	keys, err := readLogs(ctx, c.logs, "eu-frankfurt-1", "comp")
	require.NoError(t, err)
	require.Equal(t, []string{"eu-frankfurt-1|flowlogs|all|subnet1", "eu-frankfurt-1|objectstorage|write|bucket1"}, keys)

	c = fakeClients(t, cfg, serve(t, ok("/logGroups", "[]")))
	keys, err = readLogs(ctx, c.logs, "r", "comp")
	require.NoError(t, err)
	require.Empty(t, keys)

	for name, rs := range map[string][]route{
		"groups denied": {denied("/logGroups")},
		"logs denied":   {denied("/logs"), ok("/logGroups", `[{"id":"lg1"}]`)},
	} {
		t.Run(name, func(t *testing.T) {
			c := fakeClients(t, cfg, serve(t, rs...))
			_, err := readLogs(ctx, c.logs, "r", "comp")
			require.Error(t, err)
		})
	}
}

func TestReadEventRulesWithoutEventType(t *testing.T) {
	cfg := testConfig(t)
	ons := `{"actions":{"actions":[{"actionType":"ONS","isEnabled":true,"lifecycleState":"ACTIVE","topicId":"t"}]}}`
	c := fakeClients(t, cfg, serve(t,
		ok("/rules/all", ons),
		ok("/rules", "["+ruleRow(t, "all", "ACTIVE", true, `{}`)+","+ruleRow(t, "filtered", "ACTIVE", true, `{"data":{"resourceName":"r"}}`)+"]")))
	types, err := readEventRules(context.Background(), c.events, "tenant")
	require.NoError(t, err)
	require.Equal(t, []string{"*"}, types[0].types, "a rule with no event type notifies on every event; a data filter does not count")
}

func TestReadMonitoringScopes(t *testing.T) {
	cfg := testConfig(t)
	cfg["discovery_mode"] = "tenancy"
	ons := `{"actions":{"actions":[{"actionType":"ONS","isEnabled":true,"lifecycleState":"ACTIVE","topicId":"t"}]}}`
	routes := []route{
		ok("/logGroups", "[]"), ok("/rules/r1", ons),
		ok("/rules", "["+ruleRow(t, "r1", "ACTIVE", true, `{"eventType":["a"]}`)+"]"),
		ok("/subscriptions", `[{"lifecycleState":"ACTIVE"}]`)}
	noFail := func(string, error) error { return nil }
	for name, tt := range map[string]struct {
		compartment string
		events      bool
	}{"root reads rules and subscriptions": {"tenant", true}, "a child reads subscriptions only": {"child", false}} {
		t.Run(name, func(t *testing.T) {
			scoped := map[string]string{"discovery_mode": "tenancy", "tenancy_id": "tenant", "region": "r1", "compartment_id": tt.compartment}
			var ev scopeEvidence
			require.NoError(t, readMonitoring(context.Background(), scoped, fakeClients(t, cfg, serve(t, routes...)), noFail, &ev))
			require.True(t, ev.subsRead)
			require.Equal(t, 1, ev.subscriptions)
			require.Equal(t, tt.events, ev.eventsRead)
		})
	}
	t.Run("a denied subscription read in a child is not a count of zero", func(t *testing.T) {
		scoped := map[string]string{"discovery_mode": "tenancy", "tenancy_id": "tenant", "region": "r1", "compartment_id": "child"}
		var ev scopeEvidence
		failed := false
		fail := func(string, error) error { failed = true; return nil }
		require.NoError(t, readMonitoring(context.Background(), scoped, fakeClients(t, cfg, serve(t, ok("/logGroups", "[]"), denied("/subscriptions"))), fail, &ev))
		require.True(t, failed)
		require.False(t, ev.subsRead)
	})
}
