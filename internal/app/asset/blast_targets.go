package asset

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// lbTargetGroupType is the AWS collector's target group asset type.
const lbTargetGroupType = "lb_target_group"

// UnresolvedIPTargets reports an IP target group registering an address in
// its VPC that no asset in held holds: an EKS pod whose node's secondary
// addresses were not read, a pod on a branch ENI, a Fargate pod, an awsvpc
// ECS task, or a host outside the inventory. Correlation draws no edge for
// it (correlate lb_routing tgTargets), so what the address is stays unwalked.
func UnresolvedIPTargets(tg Asset, held PrivateAddrIndex) bool {
	if tg.Metadata["target_type"] != "ip" {
		return false
	}
	vpc := tg.Metadata["vpc_id"]
	for _, ip := range strings.Split(tg.Metadata["targets"], ",") {
		ip = strings.TrimSpace(ip)
		if ip == "" || strings.HasSuffix(ip, "@all") {
			continue // "@all" lies outside the group's VPC
		}
		if len(held.Owners(tg.AccountID, vpc, ip)) == 0 {
			return true
		}
	}
	return false
}

// forwardedTargetGroups are the target groups a load balancer's listeners
// forward to (the AWS collector's listener_forwarding). known is false for an
// AWS ELBv2 balancer whose key is absent or malformed: its listeners were not
// all read, so where it forwards is unknown. A classic or non-AWS balancer
// forwards to no target group.
func forwardedTargetGroups(lb Asset) (ids []string, known bool) {
	if lb.Provider != ProviderAWS || lb.Metadata["type"] == "classic" {
		return nil, true
	}
	var listeners []struct {
		TargetGroups []string `json:"target_groups"`
	}
	raw, ok := lb.Metadata["listener_forwarding"]
	if !ok || json.Unmarshal([]byte(raw), &listeners) != nil {
		return nil, false
	}
	for _, l := range listeners {
		ids = append(ids, l.TargetGroups...)
	}
	slices.Sort(ids)
	return slices.Compact(ids), true
}

// unresolvedTargetFloor is why an outward walk holding assets counts only a
// floor through a target group, or "": a target group it holds, or one a
// load balancer it holds forwards to, whose registrations were not read, that
// is not in the inventory, or that registers an address no asset of the walk
// holds (UnresolvedIPTargets); or an AWS ELBv2 balancer whose listeners were
// not all read. Traffic reaches whatever holds that address, which the walk
// did not count, so its zero is not "forwards to nothing".
func (s *Service) unresolvedTargetFloor(ctx context.Context, assets []Asset) (string, error) {
	held := make(map[string]bool, len(assets))
	for _, a := range assets {
		held[a.ID] = true
	}
	var groups []Asset
	var forwarded []string
	for _, a := range assets {
		switch a.Type {
		case lbTargetGroupType:
			groups = append(groups, a)
		case "load_balancer":
			ids, known := forwardedTargetGroups(a)
			if !known {
				return graphschema.BlastUnresolvedTargetNote, nil
			}
			for _, id := range ids {
				if !held[id] && !slices.Contains(forwarded, id) {
					forwarded = append(forwarded, id)
				}
			}
		}
	}
	if len(forwarded) > 0 {
		rows, err := s.repo.ByIDs(ctx, forwarded)
		if err != nil {
			return "", fmt.Errorf("unresolvedTargetFloor: %d target groups: %w", len(forwarded), err)
		}
		found := make(map[string]bool, len(rows))
		for _, r := range rows {
			found[r.ID] = true
		}
		for _, id := range forwarded {
			if !found[id] {
				return graphschema.BlastUnresolvedTargetNote, nil
			}
		}
		groups = append(groups, rows...)
	}
	if len(groups) == 0 {
		return "", nil
	}
	var addrs PrivateAddrIndex
	for _, a := range assets {
		addrs.Add(a.ID, a.AccountID, a.Metadata["vpc_id"], a.PrivateIP, a.Metadata[MetaPrivateIPs], a.Metadata[MetaIPv4Prefixes])
	}
	for _, g := range groups {
		if _, read := g.Metadata["targets"]; !read || UnresolvedIPTargets(g, addrs) {
			return graphschema.BlastUnresolvedTargetNote, nil
		}
	}
	return "", nil
}

// blastLowerBound is blastLowerBoundFor with the target-group floor of an
// outward walk: an identity's unmodelled grants first, then a forward to an
// address the walk did not reach, then (both ways) the inward floor.
func (s *Service) blastLowerBound(ctx context.Context, dir Direction, seed Asset, assets []Asset) (string, error) {
	switch dir {
	case DirAttack, DirOut, DirBoth:
		if why := BlastLowerBoundOf(assets); why != "" {
			return why, nil
		}
		// A workload whose image set was not all re-read: the graph engine
		// skips its unconfirmed runs_image edges and says so, and this walk,
		// which follows them, says the same rather than read as exact.
		for _, a := range assets {
			if graphschema.UnconfirmedSource(a.Metadata) {
				return graphschema.BlastUnconfirmedNote, nil
			}
		}
		why, err := s.unresolvedTargetFloor(ctx, assets)
		if err != nil || why != "" {
			return why, err
		}
	}
	return blastLowerBoundFor(dir, seed, assets), nil
}
