package asset

import (
	"net/netip"
	"slices"
	"strings"
)

// Metadata keys of an ec2_instance listing every private IPv4 address its
// attached network interfaces hold: the primary and secondary addresses of
// each ENI (an EKS node's VPC CNI hands its pods secondary addresses), and the
// /28 prefixes delegated to them (VPC CNI prefix mode). PrivateIP stays the
// instance's primary address only.
const (
	MetaPrivateIPs   = "private_ips"
	MetaIPv4Prefixes = "ipv4_prefixes"
)

// PrivateAddrIndex places private IPv4 addresses: the same 10.0.1.5 is a
// different host in every VPC, and VPCs in different accounts can overlap, so
// an address is looked up only in its own account and VPC.
type PrivateAddrIndex struct {
	vpcs map[privatePlace]*vpcAddrs
}

type privatePlace struct{ account, vpc string }

type vpcAddrs struct {
	exact    map[netip.Addr][]string
	prefixes []prefixOwner
}

type prefixOwner struct {
	prefix netip.Prefix
	id     string
}

// Add files the addresses of asset id, placed in account and vpc: primary (a
// comma-separated PrivateIP), ips (MetaPrivateIPs) and prefixes
// (MetaIPv4Prefixes). An asset with no VPC places nothing: a private address
// means nothing outside its VPC. Values that do not parse are skipped.
func (x *PrivateAddrIndex) Add(id, account, vpc, primary, ips, prefixes string) {
	if vpc == "" {
		return
	}
	if x.vpcs == nil {
		x.vpcs = map[privatePlace]*vpcAddrs{}
	}
	k := privatePlace{account: account, vpc: vpc}
	v := x.vpcs[k]
	if v == nil {
		v = &vpcAddrs{exact: map[netip.Addr][]string{}}
		x.vpcs[k] = v
	}
	for _, s := range splitAddrList(primary + "," + ips) {
		if a, err := netip.ParseAddr(s); err == nil && !slices.Contains(v.exact[a], id) {
			v.exact[a] = append(v.exact[a], id)
		}
	}
	for _, s := range splitAddrList(prefixes) {
		if p, err := netip.ParsePrefix(s); err == nil {
			v.prefixes = append(v.prefixes, prefixOwner{prefix: p.Masked(), id: id})
		}
	}
}

// Owners returns the ids of the assets holding ip in account and vpc: those
// with the address itself, or else those with a delegated prefix containing
// it. nil when none does, or when ip is not an address.
func (x PrivateAddrIndex) Owners(account, vpc, ip string) []string {
	v := x.vpcs[privatePlace{account: account, vpc: vpc}]
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if v == nil || err != nil {
		return nil
	}
	if ids := v.exact[a]; len(ids) > 0 {
		return ids
	}
	var out []string
	for _, p := range v.prefixes {
		if p.prefix.Contains(a) && !slices.Contains(out, p.id) {
			out = append(out, p.id)
		}
	}
	return out
}

func splitAddrList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}
