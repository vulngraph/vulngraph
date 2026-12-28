package graphstore

import (
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// lbTargetGroupType is the AWS collector's target group asset type.
const lbTargetGroupType = "lb_target_group"

// unreadTargetGroup reports a target group whose registered targets were not
// read (collect/aws elb_target_groups.go writes "targets", empty when the group
// is observed empty, and leaves it absent when DescribeTargetHealth failed).
func unreadTargetGroup(a asset.Asset) bool {
	if a.Type != lbTargetGroupType {
		return false
	}
	_, read := a.Metadata["targets"]
	return !read
}

// unreadClassicLB reports a Classic Load Balancer whose registered instances
// were not read (collect/aws elb_classic.go writes "instances", empty when
// none is registered; a row written before it read them has no key).
func unreadClassicLB(a asset.Asset) bool {
	if a.Type != "load_balancer" || a.Metadata["type"] != "classic" {
		return false
	}
	_, read := a.Metadata["instances"]
	return !read
}

// overlayTargetGroup reports a target group behindUnreadTargets reads: one
// whose targets were not read, or an IP group, whose addresses it resolves;
// or a Classic Load Balancer whose registrations were not read.
// filterEngineAssets keeps such a row so the snapshot path sees it too.
func overlayTargetGroup(a asset.Asset) bool {
	return unreadTargetGroup(a) || ipTargetGroup(a) || unreadClassicLB(a)
}

// ipTargetGroup reports a target group that registers IP targets, whose
// addresses behindUnreadTargets resolves.
func ipTargetGroup(a asset.Asset) bool {
	return a.Type == lbTargetGroupType && a.Metadata["target_type"] == "ip"
}

// behindUnreadTargets returns the assets an internet-reachable load balancer
// may forward to through a target group whose registrations were not read, or
// that registers an address no inventoried instance holds. The balancer
// reaches them or not, and the sweep cannot tell, so not reaching one is no
// measurement: signalsFor serves it ReachUnknown, never ReachNone.
//
// The candidates are what the group's target type can hold: EC2 instances
// (instance and ip targets) and ALBs in the group's VPC, or Lambda functions in
// its account and region. A group whose balancers are all unreached adds
// nothing: whatever it holds, it holds no internet path. A reached Classic
// Load Balancer whose registrations were not read may forward to any EC2
// instance in its VPC.
func behindUnreadTargets(assets []asset.Asset, hops map[string]int) map[string]bool {
	type scope struct{ vpc, account, region, kind string }
	var (
		scopes   []scope
		ipGroups []asset.Asset
	)
	for _, a := range assets {
		if unreadClassicLB(a) {
			if _, reached := hops[a.ID]; reached {
				// Bounded by its account and region too: a balancer with no
				// recorded VPC must not make every instance everywhere unknown.
				scopes = append(scopes, scope{vpc: a.Metadata["vpc_id"], account: a.AccountID, region: a.Region, kind: "ec2_instance"})
			}
			continue
		}
		if !overlayTargetGroup(a) || !anyReached(a.Metadata["load_balancer_arns"], hops) {
			continue
		}
		if !unreadTargetGroup(a) {
			ipGroups = append(ipGroups, a) // read: unknown only if an address does not resolve
			continue
		}
		switch a.Metadata["target_type"] {
		case "instance", "ip":
			scopes = append(scopes, scope{vpc: a.Metadata["vpc_id"], kind: "ec2_instance"})
		case "alb":
			scopes = append(scopes, scope{vpc: a.Metadata["vpc_id"], kind: "load_balancer"})
		case "lambda":
			scopes = append(scopes, scope{account: a.AccountID, region: a.Region, kind: "lambda_function"})
		default:
			// An unrecorded target type could hold any of them.
			scopes = append(scopes, scope{vpc: a.Metadata["vpc_id"], kind: "ec2_instance"},
				scope{vpc: a.Metadata["vpc_id"], kind: "load_balancer"},
				scope{account: a.AccountID, region: a.Region, kind: "lambda_function"})
		}
	}
	if len(ipGroups) > 0 {
		var instanceIPs asset.PrivateAddrIndex
		for _, a := range assets {
			if a.Type == "ec2_instance" {
				instanceIPs.Add(a.ID, a.AccountID, a.Metadata["vpc_id"], a.PrivateIP,
					a.Metadata["private_ips"], a.Metadata["ipv4_prefixes"])
			}
		}
		for _, a := range ipGroups {
			if asset.UnresolvedIPTargets(a, instanceIPs) {
				scopes = append(scopes, scope{vpc: a.Metadata["vpc_id"], kind: "ec2_instance"})
			}
		}
	}
	out := map[string]bool{}
	if len(scopes) == 0 {
		return out
	}
	for _, a := range assets {
		for _, s := range scopes {
			if a.Type != s.kind {
				continue
			}
			if s.kind == "lambda_function" {
				if a.AccountID == s.account && a.Region == s.region {
					out[a.ID] = true
				}
			} else if (s.vpc == "" || a.Metadata["vpc_id"] == s.vpc) &&
				(s.account == "" || a.AccountID == s.account) && (s.region == "" || a.Region == s.region) {
				// An unrecorded VPC bounds nothing beyond the scope's account
				// and region, when it names them.
				out[a.ID] = true
			}
		}
	}
	return out
}

// anyReached reports whether any of the comma-separated load balancers has a
// hop count.
func anyReached(lbs string, hops map[string]int) bool {
	for _, id := range strings.Split(lbs, ",") {
		if _, ok := hops[strings.TrimSpace(id)]; ok && id != "" {
			return true
		}
	}
	return false
}
