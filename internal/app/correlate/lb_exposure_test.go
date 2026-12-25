package correlate

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func lbExposureOf(t *testing.T, assets ...asset.Asset) (edges []asset.Edge, demotions []Demotion) {
	t.Helper()
	g := NewGraph(assets)
	for e := range (InternetReachability{}).Edges(g) {
		if e.SrcType == "load_balancer" {
			edges = append(edges, e)
		}
	}
	return edges, InternetReachability{}.Demotions(g)
}

// Internet-facing ALBs with world-open groups were only ever possible, the
// same grade as a CloudFront-only ALB. The listeners are now graded against
// the groups.
func TestInternetReachability_LoadBalancerListeners(t *testing.T) {
	open443 := `[{"port":443,"protocol":"HTTPS","forward":"open","target_groups":["` + testTG + `"]}]`
	world443 := `[{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["0.0.0.0/0"]}]`
	for _, tc := range []struct {
		name     string
		assets   []asset.Asset
		wantTier string
		wantVia  string
		demoted  bool
	}{
		{"world-open group on an open listener confirms", []asset.Asset{
			lbAsset(testLB, "application", "sg-0lb", open443), sgWithIngress("sg-0lb", world443),
		}, asset.PublicAccessConfirmed, viaLBListenerOpen, false},
		{"CDN prefix list only is possible", []asset.Asset{
			lbAsset(testLB, "application", "sg-0lb", open443),
			sgWithIngress("sg-0lb", `[{"protocol":"tcp","from_port":443,"to_port":443,"prefix_lists":["pl-0cdn"]}]`),
		}, asset.PublicAccessPossible, viaLBListenerRestricted, false},
		{"header-gated listener is possible", []asset.Asset{
			lbAsset(testLB, "application", "sg-0lb", `[{"port":443,"protocol":"HTTPS","forward":"gated","target_groups":["`+testTG+`"]}]`),
			sgWithIngress("sg-0lb", world443),
		}, asset.PublicAccessPossible, viaLBListenerRestricted, false},
		{"world-open on a port no listener uses is closed", []asset.Asset{
			lbAsset(testLB, "application", "sg-0lb", open443),
			sgWithIngress("sg-0lb", `[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["0.0.0.0/0"]},
				{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["10.0.0.0/8"]}]`),
		}, "", "", true},
		{"unread listeners keep the scheme-only tier", []asset.Asset{
			lbAsset(testLB, "application", "sg-0lb", ""), sgWithIngress("sg-0lb", world443),
		}, asset.PublicAccessPossible, "managed_public", false},
		{"unread group keeps the scheme-only tier", []asset.Asset{
			lbAsset(testLB, "application", "sg-0unread", open443),
		}, asset.PublicAccessPossible, "managed_public", false},
		{"NLB without groups confirms on an open listener", []asset.Asset{
			lbAsset(testNLB, "network", "", `[{"port":443,"protocol":"TCP","forward":"open","target_groups":["`+testTG+`"]}]`),
		}, asset.PublicAccessConfirmed, viaLBListenerOpen, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			edges, demotions := lbExposureOf(t, tc.assets...)
			if tc.demoted {
				require.Empty(t, edges)
				require.Len(t, demotions, 1)
				require.Equal(t, demotedLBGroupsClosed, demotions[0].Reason)
				return
			}
			require.Len(t, edges, 1)
			require.Equal(t, tc.wantTier, edges[0].Properties[asset.EdgePropPublicAccess])
			require.Equal(t, tc.wantVia, edges[0].Properties["via"])
			require.Empty(t, demotions)
		})
	}
}
