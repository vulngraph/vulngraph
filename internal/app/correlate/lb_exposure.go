package correlate

import (
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Exposure basis of an internet-facing AWS load balancer, graded from its
// listeners against its security groups.
const (
	// viaLBListenerOpen: a listener the groups admit from the whole internet
	// of an address family the balancer answers on forwards requests with no
	// authentication, JWT validation, client certificate or caller-pinning
	// rule.
	viaLBListenerOpen = "aws_lb_listener_world_open"
	// viaLBListenerRestricted: a listener is reachable, or may be, but not
	// provably by anyone: it sits behind one of those gates, only redirects,
	// is admitted from a public allowlist or a managed prefix list whose
	// entries are not read (a CDN origin-facing list is the common case), is
	// open only on IPv6 while the balancer's address type is unread, or is a
	// TCP/UDP listener on an NLB without security groups (the targets' own
	// groups, which then filter, are not evaluated).
	viaLBListenerRestricted = "aws_lb_listener_restricted"
	// demotedLBGroupsClosed: every group was read and admits only private
	// ranges or other security groups on every listener port.
	demotedLBGroupsClosed = "aws_lb_sg_closed"
	// demotedLBNoListeners: the listeners were read and there are none, so
	// nothing answers on the balancer.
	demotedLBNoListeners = "aws_lb_no_listeners"
)

// lbExposure grades an internet-facing AWS load balancer that the collector
// marked public. handled is false when the listeners or a security group were
// not read (or the balancer is not one the AWS collector graded): the caller
// then keeps the scheme-only possible tier, never a clean verdict.
//
// WAF web ACLs are not read; a WAF filters requests but does not close the
// network path, so it does not change the tier.
func lbExposure(g Graph, lb asset.Asset) (edge asset.Edge, demotion string, handled bool) {
	listeners, known := lbListeners(lb)
	if !known {
		return asset.Edge{}, "", false
	}
	if len(listeners) == 0 {
		return asset.Edge{}, demotedLBNoListeners, true
	}
	sgs, sgKnown, filtered := lbSecurityGroups(g, lb)
	if !sgKnown {
		return asset.Edge{}, "", false
	}
	v4Public, v6Public, v6Known := lbAddressFamilies(lb.Metadata["ip_address_type"])
	var open, restricted []lbListener
	for _, l := range listeners {
		if !filtered {
			// No groups on an NLB: the listener is reachable from anywhere.
			// A TLS listener terminates on the balancer, so an open one is
			// proven; a TCP/UDP one passes through to targets whose own
			// groups filter it, which are not evaluated here.
			if l.Forward == lbForwardOpen && strings.EqualFold(l.Protocol, "TLS") {
				open = append(open, l)
			} else {
				restricted = append(restricted, l)
			}
			continue
		}
		adm := admissionFor(sgs, func(r ingressRule) bool { return ruleCoversListener(r, l) })
		world := (adm.v4World && v4Public) || (adm.v6World && v6Public)
		switch {
		case world && l.Forward == lbForwardOpen:
			open = append(open, l)
		case world, adm.v6World && !v6Known, adm.prefix, adm.public:
			restricted = append(restricted, l)
		}
	}
	props := map[string]string{"security_groups": lb.Metadata["security_groups"]}
	switch {
	case len(open) > 0:
		props["ports"] = listenerPortList(open)
		return exposureEdge(lb, viaLBListenerOpen, asset.PublicAccessConfirmed, props), "", true
	case len(restricted) > 0:
		props["ports"] = listenerPortList(restricted)
		return exposureEdge(lb, viaLBListenerRestricted, asset.PublicAccessPossible, props), "", true
	}
	return asset.Edge{}, demotedLBGroupsClosed, true
}

// lbAddressFamilies reads ip_address_type. An internet-facing balancer always
// answers on IPv4 unless it is dualstack-without-public-ipv4, and on IPv6 only
// when dualstack. An unread type leaves IPv6 unknown (v6Known false).
func lbAddressFamilies(ipType string) (v4Public, v6Public, v6Known bool) {
	switch ipType {
	case "ipv4":
		return true, false, true
	case "dualstack":
		return true, true, true
	case "dualstack-without-public-ipv4":
		return false, true, true
	}
	return true, false, false
}
