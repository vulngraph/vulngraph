package correlate

import (
	"net/netip"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/cidrset"
)

// sgAdmission is who the ingress rules of a set of AWS security groups admit
// on one port, taken over the union of every rule that covers it: two rules
// for 0.0.0.0/1 and 128.0.0.0/1 open the port to the world as surely as one
// for 0.0.0.0/0.
type sgAdmission struct {
	v4World bool // the union spans 0.0.0.0/0
	v6World bool // the union spans ::/0
	prefix  bool // a managed prefix list is admitted; its entries are not read
	public  bool // some admitted range holds public addresses
}

// closed reports that only private ranges, or security groups, are admitted:
// nothing on the internet reaches the port.
func (a sgAdmission) closed() bool { return !a.v4World && !a.v6World && !a.prefix && !a.public }

// admissionFor folds the rules of sgs that covers accepts.
func admissionFor(sgs []asset.Asset, covers func(ingressRule) bool) sgAdmission {
	var cidrs []string
	var out sgAdmission
	for _, sg := range sgs {
		for _, r := range parseIngress(sg.Metadata["ingress"]) {
			if !covers(r) {
				continue
			}
			cidrs = append(cidrs, r.CIDRs...)
			out.prefix = out.prefix || len(r.PrefixLists) > 0
		}
	}
	ps := cidrset.Parse(cidrs)
	out.v4World = cidrset.Cover(ps, cidrset.WorldV4)
	out.v6World = cidrset.Cover(ps, cidrset.WorldV6)
	for _, p := range ps {
		if !isPrivatePrefix(p) {
			out.public = true
		}
	}
	return out
}

// privateRanges hold no address an internet client sends from: RFC 1918,
// carrier-grade NAT, link-local, loopback and IPv6 unique-local.
var privateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("::1/128"),
}

// isPrivatePrefix reports a range wholly inside one private range.
func isPrivatePrefix(p netip.Prefix) bool {
	p = p.Masked()
	for _, r := range privateRanges {
		if p.Addr().Is4() == r.Addr().Is4() && p.Bits() >= r.Bits() && r.Contains(p.Addr()) {
			return true
		}
	}
	return false
}
