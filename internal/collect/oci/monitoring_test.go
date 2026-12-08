package oci

import (
	"context"
	"encoding/json"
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
		{name: "no event type", condition: `{}`},
		{name: "not json", condition: `nope`},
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
		types, err := readEventRules(ctx, c.events, "tenant")
		require.NoError(t, err)
		require.Equal(t, []string{"com.oraclecloud.identitycontrolplane.createpolicy"}, types)
	})
	t.Run("no rules is an observation", func(t *testing.T) {
		c := fakeClients(t, cfg, serve(t, ok("/rules", "[]")))
		types, err := readEventRules(ctx, c.events, "tenant")
		require.NoError(t, err)
		require.Empty(t, types)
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

func TestCountSubscriptions(t *testing.T) {
	cfg := testConfig(t)
	ctx := context.Background()
	c := fakeClients(t, cfg, serve(t, ok("/subscriptions", `[{"lifecycleState":"ACTIVE"},{"lifecycleState":"PENDING"},{"lifecycleState":"ACTIVE"}]`)))
	n, err := countSubscriptions(ctx, c.subs, "tenant")
	require.NoError(t, err)
	require.Equal(t, 2, n)

	c = fakeClients(t, cfg, serve(t, ok("/subscriptions", "[]")))
	n, err = countSubscriptions(ctx, c.subs, "tenant")
	require.NoError(t, err)
	require.Zero(t, n)

	c = fakeClients(t, cfg, serve(t, denied("/subscriptions")))
	_, err = countSubscriptions(ctx, c.subs, "tenant")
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
