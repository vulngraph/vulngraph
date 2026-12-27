package asset

import (
	"maps"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func gateFixture() []Asset {
	const acct, vpc = "111111111111", "vpc-1"
	fwd := func(tgs ...string) string {
		out := `[{"port":443,"protocol":"TCP","forward":"open","target_groups":[`
		for i, tg := range tgs {
			if i > 0 {
				out += ","
			}
			out += `"` + tg + `"`
		}
		return out + `]}]`
	}
	return []Asset{
		{ID: "nlb-ip", Type: "load_balancer", Provider: ProviderAWS, AccountID: acct, Metadata: map[string]string{"type": "network", "listener_forwarding": fwd("tg-ip")}},
		{ID: "tg-ip", Type: lbTargetGroupType, AccountID: acct, Metadata: map[string]string{"target_type": "ip", "vpc_id": vpc, "targets": "10.0.0.5,10.0.0.6@all"}},
		{ID: "node", Type: "ec2_instance", AccountID: acct, PrivateIP: "10.0.0.4", Metadata: map[string]string{"vpc_id": vpc, MetaPrivateIPs: "10.0.0.4,10.0.0.5", "noise": "x"}},
		{ID: "nlb-gone", Type: "load_balancer", Provider: ProviderAWS, AccountID: acct, Metadata: map[string]string{"type": "network", "listener_forwarding": fwd("tg-not-inventoried")}},
		{ID: "alb-unread", Type: "load_balancer", Provider: ProviderAWS, AccountID: acct, Metadata: map[string]string{"type": "application"}},
		{ID: "tg-unread", Type: lbTargetGroupType, AccountID: acct, Metadata: map[string]string{"target_type": "instance"}},
		{ID: "tg-pod", Type: lbTargetGroupType, AccountID: acct, Metadata: map[string]string{"target_type": "ip", "vpc_id": vpc, "targets": "10.0.9.9"}},
		{ID: "clb", Type: "load_balancer", Provider: ProviderAWS, AccountID: acct, Metadata: map[string]string{"type": "classic", "instances": "node"}},
		{ID: "clb-gone", Type: "load_balancer", Provider: ProviderAWS, AccountID: acct, Metadata: map[string]string{"type": "classic", "instances": "i-gone"}},
		{ID: "clb-unread", Type: "load_balancer", Provider: ProviderAWS, AccountID: acct, Metadata: map[string]string{"type": "classic"}},
		// Not AWS: no gate, whatever its keys say.
		{ID: "gcp-lb", Type: "load_balancer", Provider: "gcp", Metadata: map[string]string{"type": "classic"}},
	}
}

func TestTargetGates(t *testing.T) {
	gates := TargetGates(gateFixture())
	for _, id := range []string{"nlb-gone", "alb-unread", "tg-unread", "tg-pod", "clb-gone", "clb-unread"} {
		assert.True(t, gates[id].Unresolved, id)
	}
	for _, id := range []string{"nlb-ip", "tg-ip"} {
		require.Equal(t, [][]string{{"node"}}, gates[id].Addresses, id)
		assert.True(t, gates[id].Floors(func(string) bool { return false }), "%s: the walk must hold the node holding its address", id)
		assert.False(t, gates[id].Floors(func(h string) bool { return h == "node" }), id)
	}
	_, clb := gates["clb"]
	assert.False(t, clb, "a classic balancer whose every registration is inventoried has no gate")
	_, gcp := gates["gcp-lb"]
	assert.False(t, gcp, "only an AWS balancer forwards through listener keys")
}

// The graph engine's bulk sync projects metadata, so TargetGateKeys must
// carry everything a gate reads: gates over the projected rows are the gates
// over the full ones.
func TestTargetGateKeysCoverTheGate(t *testing.T) {
	full := gateFixture()
	projected := make([]Asset, len(full))
	for i, a := range full {
		a.Metadata = maps.Clone(a.Metadata)
		maps.DeleteFunc(a.Metadata, func(k, _ string) bool { return !slices.Contains(TargetGateKeys, k) })
		projected[i] = a
	}
	require.Equal(t, TargetGates(full), TargetGates(projected))
}
