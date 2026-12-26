package asset

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// An internal NLB whose only target is an address no inventoried asset holds
// walks to nothing, and that zero is a floor, not a measurement: traffic
// reaches whatever holds the address. A forward whose every address resolves
// to an asset the walk reached is measured, and an unread forward target
// group is a floor too.
func TestBlastRadius_ForwardToAnUnresolvedAddressIsAFloor(t *testing.T) {
	const acct, vpc = "533284743113", "vpc-1"
	forwarding := func(tg string) map[string]string {
		return map[string]string{"listener_forwarding": `[{"port":5432,"protocol":"TCP","forward":"open","target_groups":["` + tg + `"]}]`}
	}
	ipGroup := func(id, targets string) Asset {
		return Asset{ID: id, Type: lbTargetGroupType, AccountID: acct,
			Metadata: map[string]string{"target_type": "ip", "vpc_id": vpc, "targets": targets}}
	}
	repo := newFakeRepo()
	repo.assets["nlb"] = Asset{ID: "nlb", Type: "load_balancer", Provider: ProviderAWS, AccountID: acct, Metadata: forwarding("tg-unresolved")}
	repo.assets["tg-unresolved"] = ipGroup("tg-unresolved", "10.17.11.123")
	repo.assets["nlb-ok"] = Asset{ID: "nlb-ok", Type: "load_balancer", Provider: ProviderAWS, AccountID: acct, Metadata: forwarding("tg-ok")}
	repo.assets["tg-ok"] = ipGroup("tg-ok", "10.0.0.5")
	repo.assets["i-1"] = Asset{ID: "i-1", Type: "ec2_instance", AccountID: acct, PrivateIP: "10.0.0.5", Metadata: map[string]string{"vpc_id": vpc}}
	repo.edges["nlb-ok"] = []Edge{{SrcID: "nlb-ok", SrcType: "load_balancer", DstID: "i-1", DstType: "ec2_instance", EdgeType: "routes_to"}}
	repo.assets["nlb-unread"] = Asset{ID: "nlb-unread", Type: "load_balancer", Provider: ProviderAWS, AccountID: acct, Metadata: forwarding("tg-unread")}
	repo.assets["tg-unread"] = Asset{ID: "tg-unread", Type: lbTargetGroupType, AccountID: acct, Metadata: map[string]string{"target_type": "instance"}}
	repo.assets["nlb-gone"] = Asset{ID: "nlb-gone", Type: "load_balancer", Provider: ProviderAWS, AccountID: acct, Metadata: forwarding("tg-not-inventoried")}
	// An ELBv2 balancer whose listeners were not all read (no
	// listener_forwarding, or one that does not parse) forwards to unknown
	// groups; a classic balancer forwards to none.
	repo.assets["nlb-listeners-unread"] = Asset{ID: "nlb-listeners-unread", Type: "load_balancer", Provider: ProviderAWS, AccountID: acct,
		Metadata: map[string]string{"type": "network"}}
	repo.assets["nlb-malformed"] = Asset{ID: "nlb-malformed", Type: "load_balancer", Provider: ProviderAWS, AccountID: acct,
		Metadata: map[string]string{"type": "network", "listener_forwarding": "{"}}
	repo.assets["clb"] = Asset{ID: "clb", Type: "load_balancer", Provider: ProviderAWS, AccountID: acct, Metadata: map[string]string{"type": "classic"}}
	svc := NewService(repo)

	clb, err := svc.BlastRadius(t.Context(), "clb", 0)
	require.NoError(t, err)
	assert.Empty(t, clb.LowerBound, "a classic balancer forwards to no target group")
	for _, id := range []string{"nlb", "tg-unresolved", "nlb-unread", "nlb-gone", "nlb-listeners-unread", "nlb-malformed"} {
		br, err := svc.BlastRadius(t.Context(), id, 0)
		require.NoError(t, err, id)
		assert.Equal(t, graphschema.BlastUnresolvedTargetNote, br.LowerBound, id)
	}
	br, err := svc.BlastRadius(t.Context(), "nlb-ok", 0)
	require.NoError(t, err)
	assert.Equal(t, 1, br.ReachableCount())
	assert.Empty(t, br.LowerBound, "every address resolves to an asset the walk reached")

	// The target group read failing is an error, never a measured zero.
	repo.byIDsErr = errors.New("clickhouse down")
	_, err = svc.BlastRadius(t.Context(), "nlb", 0)
	require.Error(t, err)
}
