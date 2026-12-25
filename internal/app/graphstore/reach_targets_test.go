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
