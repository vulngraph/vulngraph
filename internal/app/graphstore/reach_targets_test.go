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

// The audit bug: an internet-facing Classic Load Balancer (an istio ingress)
// whose registered instances were never read drew no routes_to edge, so every
// node behind it read ReachNone, "measured unreachable". A reached classic
// balancer with no instances key makes its VPC's instances unknown; one whose
// registrations were read (routes_to edges draw the reach) adds nothing.
func TestReach_BehindAClassicLBWithUnreadRegistrationsIsUnknown(t *testing.T) {
	const (
		clb     = "arn:aws:elasticloadbalancing:us-east-2:111111111111:loadbalancer/ingress"
		clbRead = "arn:aws:elasticloadbalancing:us-east-2:111111111111:loadbalancer/read"
	)
	assets := []asset.Asset{
		{ID: clb, Type: "load_balancer", Metadata: map[string]string{"type": "classic", "vpc_id": "vpc-0a"}},
		{ID: clbRead, Type: "load_balancer", Metadata: map[string]string{"type": "classic", "vpc_id": "vpc-0b", "instances": ""}},
		{ID: "i-0a", Type: "ec2_instance", Metadata: map[string]string{"vpc_id": "vpc-0a"}},
		{ID: "i-0b", Type: "ec2_instance", Metadata: map[string]string{"vpc_id": "vpc-0b"}},
		{ID: "i-0c", Type: "ec2_instance", Metadata: map[string]string{"vpc_id": "vpc-0c"}},
	}
	for i := range assets {
		assets[i].FirstDiscoveredAt = fixtureSweepView.Add(-24 * time.Hour)
	}
	var edges []asset.Edge
	for _, lb := range []string{clb, clbRead} {
		edges = append(edges, asset.Edge{SrcID: lb, SrcType: "load_balancer", DstID: InternetNodeID, DstType: "internet",
			EdgeType: "exposed_to_internet", Properties: map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessConfirmed}})
	}
	ov := newReachOverlay(assets, edges, fixtureSweepView)

	sig := func(id string) NodeSignals { return ov.signalsFor(id, NewNodeSignals(), nil, ReachNone) }
	require.Equal(t, ReachUnknown, sig("i-0a").InternetHops, "behind a reached classic balancer whose registrations were not read")
	require.Equal(t, reachWhyBehindUnread, sig("i-0a").ReachUnknownReason)
	require.Equal(t, ReachNone, sig("i-0b").InternetHops, "the registrations were read and are empty: a measurement")
	require.Equal(t, ReachNone, sig("i-0c").InternetHops, "outside the balancer's VPC")

	// A classic balancer with no recorded VPC is bounded by its account and
	// region, never every instance everywhere.
	const clbNoVPC = "arn:aws:elasticloadbalancing:us-east-2:111111111111:loadbalancer/novpc"
	scoped := []asset.Asset{
		{ID: clbNoVPC, Type: "load_balancer", AccountID: "111111111111", Region: "us-east-2", Metadata: map[string]string{"type": "classic"}},
		{ID: "i-here", Type: "ec2_instance", AccountID: "111111111111", Region: "us-east-2", Metadata: map[string]string{"vpc_id": "vpc-0x"}},
		{ID: "i-other-account", Type: "ec2_instance", AccountID: "222222222222", Region: "us-east-2", Metadata: map[string]string{"vpc_id": "vpc-0x"}},
		{ID: "i-other-region", Type: "ec2_instance", AccountID: "111111111111", Region: "eu-west-1", Metadata: map[string]string{"vpc_id": "vpc-0x"}},
	}
	for i := range scoped {
		scoped[i].FirstDiscoveredAt = fixtureSweepView.Add(-24 * time.Hour)
	}
	ov = newReachOverlay(scoped, []asset.Edge{{SrcID: clbNoVPC, SrcType: "load_balancer", DstID: InternetNodeID, DstType: "internet",
		EdgeType: "exposed_to_internet", Properties: map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessConfirmed}}}, fixtureSweepView)
	require.Equal(t, ReachUnknown, sig("i-here").InternetHops)
	require.Equal(t, ReachNone, sig("i-other-account").InternetHops)
	require.Equal(t, ReachNone, sig("i-other-region").InternetHops)

	kept := map[string]bool{}
	for _, a := range filterEngineAssets(append([]asset.Asset(nil), assets...), edges) {
		kept[a.ID] = true
	}
	require.True(t, kept[clb], "a classic balancer with unread registrations is loaded, so the snapshot path sees it too")
}

// The review's probe: an instance behind a reached classic balancer whose
// registrations were not read is unknown, but the closure copies only
// measured hop counts, so the credential it holds and the image it runs read
// ReachNone with no reason: unknown read as clean. Containment carries the
// holder's reason down every Inherit edge; contents some other path measured
// keep their hop count, and contents of a measured-unreachable holder stay
// ReachNone.
func TestReach_ContentsOfAnUnmeasuredHolderAreUnknown(t *testing.T) {
	const clb = "arn:aws:elasticloadbalancing:us-east-2:111111111111:loadbalancer/ingress"
	assets := []asset.Asset{
		{ID: clb, Type: "load_balancer", Metadata: map[string]string{"type": "classic", "vpc_id": "vpc-0a"}},
		{ID: "i-0a", Type: "ec2_instance", Metadata: map[string]string{"vpc_id": "vpc-0a"}},
		{ID: "i-0z", Type: "ec2_instance", Metadata: map[string]string{"vpc_id": "vpc-0z"}},
		{ID: "web", Type: "ec2_instance", Metadata: map[string]string{"vpc_id": "vpc-0z"}},
	}
	for i := range assets {
		assets[i].FirstDiscoveredAt = fixtureSweepView.Add(-24 * time.Hour)
	}
	edges := []asset.Edge{
		{SrcID: clb, SrcType: "load_balancer", DstID: InternetNodeID, DstType: "internet",
			EdgeType: "exposed_to_internet", Properties: map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessConfirmed}},
		{SrcID: "web", SrcType: "ec2_instance", DstID: InternetNodeID, DstType: "internet",
			EdgeType: "exposed_to_internet", Properties: map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessConfirmed}},
		{SrcID: "i-0a", SrcType: "ec2_instance", DstID: "exposed_secret:a", DstType: "exposed_secret", EdgeType: "holds_secret"},
		{SrcID: "i-0a", SrcType: "ec2_instance", DstID: "image:a", DstType: "container_image", EdgeType: "runs_image"},
		{SrcID: "repo:a", SrcType: "github_repo", DstID: "i-0a", DstType: "ec2_instance", EdgeType: "deploys_to"},
		{SrcID: "i-0a", SrcType: "ec2_instance", DstID: "image:shared", DstType: "container_image", EdgeType: "runs_image"},
		{SrcID: "web", SrcType: "ec2_instance", DstID: "image:shared", DstType: "container_image", EdgeType: "runs_image"},
		{SrcID: "i-0z", SrcType: "ec2_instance", DstID: "exposed_secret:z", DstType: "exposed_secret", EdgeType: "holds_secret"},
	}
	ov := newReachOverlay(assets, edges, fixtureSweepView)
	sig := func(id string) NodeSignals { return ov.signalsFor(id, NewNodeSignals(), nil, ReachNone) }

	require.Equal(t, ReachUnknown, sig("i-0a").InternetHops)
	// holds_secret and runs_image (Inherit), deploys_to (InheritReverse).
	for _, id := range []string{"exposed_secret:a", "image:a", "repo:a"} {
		require.Equal(t, ReachUnknown, sig(id).InternetHops, id)
		require.Equal(t, reachWhyHolderPrefix+reachWhyBehindUnread, sig(id).ReachUnknownReason, "%s carries its holder's reason, named as the holder's", id)
	}
	require.Equal(t, 0, sig("image:shared").InternetHops, "a path that measured it wins")
	require.Equal(t, ReachNone, sig("exposed_secret:z").InternetHops, "a measured-unreachable holder's contents stay measured")
	require.Empty(t, sig("exposed_secret:z").ReachUnknownReason)
}
