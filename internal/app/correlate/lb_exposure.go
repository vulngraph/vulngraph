package correlate

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Exposure basis of an internet-facing AWS load balancer, graded from its
// listeners against its security groups.
const (
	// viaLBListenerOpen: a listener the groups admit from 0.0.0.0/0 forwards
	// requests with no authentication action and no caller-pinning rule.
	viaLBListenerOpen = "aws_lb_listener_world_open"
	// viaLBListenerRestricted: a listener is reachable but only behind an
	// authenticate action or a header/source-IP rule, only redirects, or is
	// admitted from a managed prefix list whose entries are not read (a CDN
	// origin-facing list is the common case).
	viaLBListenerRestricted = "aws_lb_listener_restricted"
	// demotedLBGroupsClosed: every group was read and none admits the
	// internet, or a prefix list, on any listener port.
	demotedLBGroupsClosed = "aws_lb_sg_closed"
)

// lbExposure grades an internet-facing AWS load balancer that the collector
// marked public. handled is false when the listeners or a security group were
// not read (or the balancer is not one the AWS collector graded): the caller
// then keeps the scheme-only possible tier, never a clean verdict.
//
// The confirmed tier needs all three: an internet-facing scheme (the collector
// writes public=true only for that), a listener that forwards openly, and a
// group rule admitting that listener's port from the whole IPv4 internet. An
// NLB with no security groups filters nothing, so its open listeners confirm
// on their own. WAF web ACLs are not read; a WAF filters requests but does not
// close the network path, so it does not change the tier.
func lbExposure(g Graph, lb asset.Asset) (edge asset.Edge, demoted, handled bool) {
	listeners, known := lbListeners(lb)
	if !known {
		return asset.Edge{}, false, false
	}
	sgs, sgKnown, filtered := lbSecurityGroups(g, lb)
	if !sgKnown {
		return asset.Edge{}, false, false
	}
	var open, restricted []lbListener
	for _, l := range listeners {
		world := !filtered || lbWorldAdmits(sgs, l)
		switch {
		case world && l.Forward == lbForwardOpen:
			open = append(open, l)
		case world, filtered && lbPrefixAdmits(sgs, l):
			restricted = append(restricted, l)
		}
	}
	switch {
	case len(open) > 0:
		return exposureEdge(lb, viaLBListenerOpen, asset.PublicAccessConfirmed, map[string]string{
			"ports": listenerPortList(open), "security_groups": lb.Metadata["security_groups"],
		}), false, true
	case len(restricted) > 0:
		return exposureEdge(lb, viaLBListenerRestricted, asset.PublicAccessPossible, map[string]string{
			"ports": listenerPortList(restricted), "security_groups": lb.Metadata["security_groups"],
		}), false, true
	}
	return asset.Edge{}, true, true
}
