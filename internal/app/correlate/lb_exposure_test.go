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
		demotion string
	}{
		{"world-open group on an open listener confirms", []asset.Asset{
			lbAsset(testLB, "application", "sg-0lb", open443), sgWithIngress("sg-0lb", world443),
		}, asset.PublicAccessConfirmed, viaLBListenerOpen, ""},
		{"CDN prefix list only is possible", []asset.Asset{
			lbAsset(testLB, "application", "sg-0lb", open443),
			sgWithIngress("sg-0lb", `[{"protocol":"tcp","from_port":443,"to_port":443,"prefix_lists":["pl-0cdn"]}]`),
		}, asset.PublicAccessPossible, viaLBListenerRestricted, ""},
		{"header-gated listener is possible", []asset.Asset{
			lbAsset(testLB, "application", "sg-0lb", `[{"port":443,"protocol":"HTTPS","forward":"gated","target_groups":["`+testTG+`"]}]`),
			sgWithIngress("sg-0lb", world443),
		}, asset.PublicAccessPossible, viaLBListenerRestricted, ""},
		{"world-open on a port no listener uses is closed", []asset.Asset{
			lbAsset(testLB, "application", "sg-0lb", open443),
			sgWithIngress("sg-0lb", `[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["0.0.0.0/0"]},
				{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["10.0.0.0/8"]}]`),
		}, "", "", demotedLBGroupsClosed},
		{"unread listeners keep the scheme-only tier", []asset.Asset{
			lbAsset(testLB, "application", "sg-0lb", ""), sgWithIngress("sg-0lb", world443),
		}, asset.PublicAccessPossible, "managed_public", ""},
		{"unread group keeps the scheme-only tier", []asset.Asset{
			lbAsset(testLB, "application", "sg-0unread", open443),
		}, asset.PublicAccessPossible, "managed_public", ""},
		{"NLB without groups confirms on an open TLS listener", []asset.Asset{
			lbAsset(testNLB, "network", "", `[{"port":443,"protocol":"TLS","forward":"open","target_groups":["`+testTG+`"]}]`),
		}, asset.PublicAccessConfirmed, viaLBListenerOpen, ""},
		{"NLB without groups is possible on a TCP listener: the targets' groups filter it", []asset.Asset{
			lbAsset(testNLB, "network", "", `[{"port":443,"protocol":"TCP","forward":"open","target_groups":["`+testTG+`"]}]`),
		}, asset.PublicAccessPossible, viaLBListenerRestricted, ""},
		{"IPv6-only world rule confirms a dualstack balancer", []asset.Asset{
			withMeta(lbAsset(testLB, "application", "sg-0lb", open443), "ip_address_type", "dualstack"),
			sgWithIngress("sg-0lb", `[{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["::/0"]}]`),
		}, asset.PublicAccessConfirmed, viaLBListenerOpen, ""},
		{"IPv6-only world rule is possible when the address type is unread, never closed", []asset.Asset{
			lbAsset(testLB, "application", "sg-0lb", open443),
			sgWithIngress("sg-0lb", `[{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["::/0"]}]`),
		}, asset.PublicAccessPossible, viaLBListenerRestricted, ""},
		{"two half-internet rules span the world", []asset.Asset{
			lbAsset(testLB, "application", "sg-0lb", open443),
			sgWithIngress("sg-0lb", `[{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["0.0.0.0/1"]},
				{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["128.0.0.0/1"]}]`),
		}, asset.PublicAccessConfirmed, viaLBListenerOpen, ""},
		{"a public allowlist is possible, not closed", []asset.Asset{
			lbAsset(testLB, "application", "sg-0lb", open443),
			sgWithIngress("sg-0lb", `[{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["198.51.100.0/24"]}]`),
		}, asset.PublicAccessPossible, viaLBListenerRestricted, ""},
		{"read listeners and none is its own demotion", []asset.Asset{
			lbAsset(testLB, "application", "sg-0lb", `[]`), sgWithIngress("sg-0lb", world443),
		}, "", "", demotedLBNoListeners},
	} {
		t.Run(tc.name, func(t *testing.T) {
			edges, demotions := lbExposureOf(t, tc.assets...)
			if tc.demotion != "" {
				require.Empty(t, edges)
				require.Len(t, demotions, 1)
				require.Equal(t, tc.demotion, demotions[0].Reason)
				return
			}
			require.Len(t, edges, 1)
			require.Equal(t, tc.wantTier, edges[0].Properties[asset.EdgePropPublicAccess])
			require.Equal(t, tc.wantVia, edges[0].Properties["via"])
			require.Empty(t, demotions)
		})
	}
}

func withMeta(a asset.Asset, k, v string) asset.Asset {
	a.Metadata[k] = v
	return a
}
