package graphstore

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// A target group whose registrations were not read could hold any instance in
// its VPC. Serving those instances ReachNone, "measured unreachable", read a
// missing input as a clean answer; they are unknown that sweep.
func TestReach_TargetsOfAnUnreadTargetGroupAreUnknown(t *testing.T) {
	const (
		lb     = "arn:aws:elasticloadbalancing:eu-west-1:111111111111:loadbalancer/app/web/1"
		lbCold = "arn:aws:elasticloadbalancing:eu-west-1:111111111111:loadbalancer/app/internal/2"
	)
	tg := func(id, lbs, vpc, targetType string, targets *string) asset.Asset {
		meta := map[string]string{"load_balancer_arns": lbs, "vpc_id": vpc, "target_type": targetType}
		if targets != nil {
			meta["targets"] = *targets
		}
		return asset.Asset{ID: id, Type: lbTargetGroupType, AccountID: "111111111111", Region: "eu-west-1", Metadata: meta}
	}
	empty := ""
	assets := []asset.Asset{
		{ID: lb, Type: "load_balancer"},
		{ID: lbCold, Type: "load_balancer"},
		tg("tg-unread", lb, "vpc-0a", "instance", nil),
		tg("tg-read", lb, "vpc-0b", "instance", &empty),
		tg("tg-cold", lbCold, "vpc-0c", "instance", nil),
		tg("tg-fn", lb, "", "lambda", nil),
		{ID: "i-0a", Type: "ec2_instance", Metadata: map[string]string{"vpc_id": "vpc-0a"}},
		{ID: "i-0b", Type: "ec2_instance", Metadata: map[string]string{"vpc_id": "vpc-0b"}},
		{ID: "i-0c", Type: "ec2_instance", Metadata: map[string]string{"vpc_id": "vpc-0c"}},
		{ID: "fn-here", Type: "lambda_function", AccountID: "111111111111", Region: "eu-west-1"},
		{ID: "fn-elsewhere", Type: "lambda_function", AccountID: "222222222222", Region: "eu-west-1"},
	}
	edges := []asset.Edge{{SrcID: lb, SrcType: "load_balancer", DstID: InternetNodeID, DstType: "internet",
		EdgeType: "exposed_to_internet", Properties: map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessConfirmed}}}
	// Every asset predates the sweep's view, so no answer is unknown merely
	// because no sweep has drawn its edges yet (asset.FirstSeenAfterView).
	for i := range assets {
		assets[i].FirstDiscoveredAt = fixtureSweepView.Add(-24 * time.Hour)
	}
	ov := newReachOverlay(assets, edges, fixtureSweepView)

	hops := func(id string) int { return ov.signalsFor(id, NewNodeSignals(), nil, ReachNone).InternetHops }
	require.Equal(t, ReachUnknown, hops("i-0a"), "in the VPC of a reached group whose targets were not read")
	require.Equal(t, reachWhyBehindUnread, ov.signalsFor("i-0a", NewNodeSignals(), nil, ReachNone).ReachUnknownReason,
		"the asset page and get_asset_context say why its reach is not measured")
	require.Empty(t, ov.signalsFor("i-0b", NewNodeSignals(), nil, ReachNone).ReachUnknownReason)
	require.Equal(t, ReachNone, hops("i-0b"), "the group was read and is empty: a measurement")
	require.Equal(t, ReachNone, hops("i-0c"), "the unread group's balancer is not reached, so it holds no internet path")
	require.Equal(t, ReachUnknown, hops("fn-here"))
	require.Equal(t, ReachNone, hops("fn-elsewhere"))
	require.Equal(t, 0, hops(lb))

	kept := map[string]bool{}
	for _, a := range filterEngineAssets(append([]asset.Asset(nil), assets...), edges) {
		kept[a.ID] = true
	}
	require.True(t, kept["tg-unread"], "an unread group is loaded, so the snapshot path sees it too")
	require.False(t, kept["tg-read"])
}

// The live bug: an internet-facing NLB forwards to EKS pod IPs, which matched
// no instance (only the primary address was recorded), so correlation drew no
// edge and every node in the VPC read ReachNone, "measured unreachable". An
// address that resolves to no instance makes the VPC's instances unknown; one
// on a node's interfaces resolves, so the group adds nothing.
func TestReach_UnresolvedIPTargetsAreUnknown(t *testing.T) {
	const (
		acct = "111111111111"
		nlb  = "arn:aws:elasticloadbalancing:eu-west-1:111111111111:loadbalancer/net/ingress/1"
	)
	tg := func(id, vpc, targets string) asset.Asset {
		return asset.Asset{ID: id, Type: lbTargetGroupType, AccountID: acct, Region: "eu-west-1", Metadata: map[string]string{
			"load_balancer_arns": nlb, "vpc_id": vpc, "target_type": "ip", "targets": targets}}
	}
	node := func(id, vpc, primary, ips, prefixes string) asset.Asset {
		return asset.Asset{ID: id, Type: "ec2_instance", AccountID: acct, PrivateIP: primary,
			Metadata: map[string]string{"vpc_id": vpc, "private_ips": ips, "ipv4_prefixes": prefixes}}
	}
	assets := []asset.Asset{
		{ID: nlb, Type: "load_balancer"},
		tg("tg-pods", "vpc-0a", "10.12.125.233,10.12.174.5"),
		tg("tg-resolved", "vpc-0b", "10.20.0.9,10.20.1.3,192.0.2.1@all"),
		node("i-0a", "vpc-0a", "10.12.0.4", "10.12.0.4,10.12.125.233", ""),
		node("i-0b", "vpc-0b", "10.20.0.4", "10.20.0.4,10.20.0.9", "10.20.1.0/28"),
		node("i-0b2", "vpc-0b", "10.20.0.5", "10.20.0.5", ""),
	}
	for i := range assets {
		assets[i].FirstDiscoveredAt = fixtureSweepView.Add(-24 * time.Hour)
	}
	edges := []asset.Edge{{SrcID: nlb, SrcType: "load_balancer", DstID: InternetNodeID, DstType: "internet",
		EdgeType: "exposed_to_internet", Properties: map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessConfirmed}}}
	ov := newReachOverlay(assets, edges, fixtureSweepView)

	hops := func(id string) int { return ov.signalsFor(id, NewNodeSignals(), nil, ReachNone).InternetHops }
	require.Equal(t, ReachUnknown, hops("i-0a"), "10.12.174.5 is no instance's address: the pod it names may run on this node")
	require.Equal(t, ReachNone, hops("i-0b2"), "every address resolved (a secondary one, one in a delegated prefix, an @all one outside the VPC)")

	kept := map[string]bool{}
	for _, a := range filterEngineAssets(append([]asset.Asset(nil), assets...), edges) {
		kept[a.ID] = true
	}
	require.True(t, kept["tg-pods"], "an IP group is loaded, so the snapshot path resolves it too")
}
