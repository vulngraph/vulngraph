package asset

import (
	"slices"
	"strings"
)

// TargetGate is what a blast walk that holds a load balancer or target group
// must also hold for its count through it to be exact. It is the one
// definition of the target floor: the ClickHouse walk (unresolvedTargetFloor)
// and the graph engine's count both judge a walk by it, so the two cannot
// disagree about which counts are floors.
type TargetGate struct {
	// Unresolved: registrations or listeners were not read, or a group the
	// balancer forwards to, or an instance registered with it, is not in the
	// inventory. No walk can account for that traffic.
	Unresolved bool
	// Addresses are, per IP target address, the assets holding it. Traffic
	// reaches one of them, so the walk must hold at least one of each.
	Addresses [][]string
}

// TargetGateKeys are the metadata keys TargetGateOf reads: a reader that
// projects metadata (the graph engine's bulk sync) must project them all.
var TargetGateKeys = []string{
	"instances", "listener_forwarding", "targets", "target_type", "type", "vpc_id",
	MetaPrivateIPs, MetaIPv4Prefixes,
}

// Floors reports whether a walk holding what held says counts only a floor
// through the gate.
func (g TargetGate) Floors(held func(id string) bool) bool {
	if g.Unresolved {
		return true
	}
	for _, owners := range g.Addresses {
		if !slices.ContainsFunc(owners, held) {
			return true
		}
	}
	return false
}

// empty reports a gate no walk can fail.
func (g TargetGate) empty() bool { return !g.Unresolved && len(g.Addresses) == 0 }

// TargetGateOf is a's gate; ok is false for an asset that forwards nothing a
// walk must account for (anything but an AWS load balancer or a target group).
// lookup finds a forwarded target group or a registered instance in the
// inventory, and owners the assets holding a private address in an account
// and VPC (PrivateAddrIndex.Owners).
//
//   - A target group: its registrations unread is Unresolved; an IP group's
//     every address must be held by some asset (an address no asset holds is
//     Unresolved), and a walk must hold one owner of each.
//   - A Classic Load Balancer: its registrations unread, or a registered
//     instance outside the inventory, is Unresolved.
//   - An AWS ELBv2 balancer: listeners not all read, or a forwarded group
//     outside the inventory, is Unresolved; otherwise it carries the gates of
//     the groups it forwards to.
func TargetGateOf(a Asset, lookup func(id string) (Asset, bool), owners func(account, vpc, ip string) []string) (g TargetGate, ok bool) {
	switch {
	case a.Type == lbTargetGroupType:
		return groupGate(a, owners), true
	case isClassicLB(a):
		ids, read := classicBackends(a)
		if !read {
			return TargetGate{Unresolved: true}, true
		}
		for _, id := range ids {
			if _, found := lookup(id); !found {
				return TargetGate{Unresolved: true}, true
			}
		}
		return TargetGate{}, true
	case a.Type == "load_balancer":
		// forwardedTargetGroups is the one AWS check: any other balancer
		// forwards to no target group, so its gate is empty.
		ids, known := forwardedTargetGroups(a)
		if !known {
			return TargetGate{Unresolved: true}, true
		}
		for _, id := range ids {
			tg, found := lookup(id)
			if !found {
				return TargetGate{Unresolved: true}, true
			}
			if tg.Type != lbTargetGroupType {
				continue
			}
			tgGate := groupGate(tg, owners)
			if tgGate.Unresolved {
				return tgGate, true
			}
			g.Addresses = append(g.Addresses, tgGate.Addresses...)
		}
		return g, true
	}
	return TargetGate{}, false
}

// groupGate is a target group's gate (TargetGateOf).
func groupGate(tg Asset, owners func(account, vpc, ip string) []string) TargetGate {
	raw, read := tg.Metadata["targets"]
	if !read {
		return TargetGate{Unresolved: true}
	}
	if tg.Metadata["target_type"] != "ip" {
		return TargetGate{}
	}
	var g TargetGate
	vpc := tg.Metadata["vpc_id"]
	for _, ip := range strings.Split(raw, ",") {
		ip = strings.TrimSpace(ip)
		if ip == "" || strings.HasSuffix(ip, "@all") {
			continue // "@all" lies outside the group's VPC
		}
		held := owners(tg.AccountID, vpc, ip)
		if len(held) == 0 {
			return TargetGate{Unresolved: true}
		}
		g.Addresses = append(g.Addresses, held)
	}
	return g
}

// TargetGates are the non-empty gates of every load balancer and target group
// in assets, judged against assets alone: the inventory a forwarded group or
// registered instance is looked up in, and the addresses an IP target
// resolves to. Pass the whole inventory (the graph engine passes its load
// before filterEngineAssets prunes it), or a group the filter dropped reads as
// outside the inventory.
//
// Only what a gate can look up is indexed (target groups, the instances a
// classic balancer registers, and addresses only when an IP group exists), so
// a whole-estate pass stays small.
func TargetGates(assets []Asset) map[string]TargetGate {
	wanted := map[string]bool{}
	ipGroups := false
	for i := range assets {
		a := &assets[i]
		if isClassicLB(*a) {
			ids, _ := classicBackends(*a)
			for _, id := range ids {
				wanted[id] = true
			}
		}
		ipGroups = ipGroups || (a.Type == lbTargetGroupType && a.Metadata["target_type"] == "ip")
	}
	byID := map[string]int{}
	var addrs PrivateAddrIndex
	for i := range assets {
		a := &assets[i]
		if a.Type == lbTargetGroupType || wanted[a.ID] {
			byID[a.ID] = i
		}
		if ipGroups {
			addrs.Add(a.ID, a.AccountID, a.Metadata["vpc_id"], a.PrivateIP, a.Metadata[MetaPrivateIPs], a.Metadata[MetaIPv4Prefixes])
		}
	}
	lookup := func(id string) (Asset, bool) {
		i, ok := byID[id]
		if !ok {
			return Asset{}, false
		}
		return assets[i], true
	}
	out := map[string]TargetGate{}
	for i := range assets {
		if g, ok := TargetGateOf(assets[i], lookup, addrs.Owners); ok && !g.empty() {
			out[assets[i].ID] = g
		}
	}
	return out
}
