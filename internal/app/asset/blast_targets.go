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
// forwards to no target group (classicBackends reads a classic one's).
func forwardedTargetGroups(lb Asset) (ids []string, known bool) {
	if lb.Provider != ProviderAWS || isClassicLB(lb) {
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

// isClassicLB reports an AWS Classic Load Balancer.
func isClassicLB(lb Asset) bool {
	return lb.Provider == ProviderAWS && lb.Type == "load_balancer" && lb.Metadata["type"] == "classic"
}

// classicBackends are the instances registered with a Classic Load Balancer
// (the AWS collector's instances key). known is false when the key is absent:
// a row written before the collector read registrations, so what the
// balancer forwards to is unknown, never "nothing".
func classicBackends(lb Asset) (ids []string, known bool) {
	raw, ok := lb.Metadata["instances"]
	if !ok {
		return nil, false
	}
	for _, id := range strings.Split(raw, ",") {
		if id = strings.TrimSpace(id); id != "" {
			ids = append(ids, id)
		}
	}
	return ids, true
}

// unresolvedTargetFloor is why an outward walk holding assets counts only a
// floor through a load balancer or target group (TargetGate), or "". The
// groups a balancer forwards to and the instances registered with a classic
// one that the walk does not hold are read, and an IP target resolves only to
// an asset the walk holds: traffic reaches whatever holds that address, which
// the walk did not count, so its zero is not "forwards to nothing".
func (s *Service) unresolvedTargetFloor(ctx context.Context, assets []Asset) (string, error) {
	held := make(map[string]Asset, len(assets))
	for _, a := range assets {
		held[a.ID] = a
	}
	var missing []string
	for _, a := range assets {
		var ids []string
		switch {
		case isClassicLB(a):
			ids, _ = classicBackends(a)
		case a.Type == "load_balancer":
			ids, _ = forwardedTargetGroups(a)
		}
		for _, id := range ids {
			if _, ok := held[id]; !ok && !slices.Contains(missing, id) {
				missing = append(missing, id)
			}
		}
	}
	fetched := map[string]Asset{}
	if len(missing) > 0 {
		rows, err := s.repo.ByIDs(ctx, missing)
		if err != nil {
			return "", fmt.Errorf("unresolvedTargetFloor: %d targets: %w", len(missing), err)
		}
		for _, r := range rows {
			fetched[r.ID] = r
		}
	}
	lookup := func(id string) (Asset, bool) {
		if a, ok := held[id]; ok {
			return a, true
		}
		a, ok := fetched[id]
		return a, ok
	}
	var addrs PrivateAddrIndex
	for _, a := range assets {
		addrs.Add(a.ID, a.AccountID, a.Metadata["vpc_id"], a.PrivateIP, a.Metadata[MetaPrivateIPs], a.Metadata[MetaIPv4Prefixes])
	}
	inWalk := func(id string) bool { _, ok := held[id]; return ok }
	for _, a := range assets {
		if g, ok := TargetGateOf(a, lookup, addrs.Owners); ok && g.Floors(inWalk) {
			return graphschema.BlastUnresolvedTargetNote, nil
		}
	}
	return "", nil
}

// blastLowerBound is walkFloor, with a structural walk (out, both) from a
// seed the attacker walk cannot measure (graphschema.BlastSinkReason) named
// as a floor first: a bucket's 0 out is not "its contents unlock nothing".
func (s *Service) blastLowerBound(ctx context.Context, dir Direction, seed Asset, assets []Asset) (string, error) {
	why, err := s.walkFloor(ctx, dir, seed, assets)
	if err != nil {
		return "", err
	}
	if dir == DirOut || dir == DirBoth {
		why = graphschema.BlastLowerBoundJoin(graphschema.BlastSinkReason(seed.Type, seed.ID), why)
	}
	return why, nil
}

// walkFloor is blastLowerBoundFor with the target-group floor of an
// outward walk: an identity's unmodelled grants and a workload's unconfirmed
// images first, both named when both hold (BlastLowerBoundOf: the walk holds
// every source whose unconfirmed edge it left uncounted, with its metadata)
// and an execution role the inventory does not hold (missingExecRoleFloor),
// all named when they hold, then a forward to an address the walk did not
// reach, then (both ways) the inward floor.
func (s *Service) walkFloor(ctx context.Context, dir Direction, seed Asset, assets []Asset) (string, error) {
	switch dir {
	case DirAttack, DirOut, DirBoth:
		missingRole, err := s.missingExecRoleFloor(ctx, assets)
		if err != nil {
			return "", err
		}
		if why := BlastLowerBoundOf(assets); why != "" || missingRole != "" {
			return graphschema.BlastLowerBoundJoin(why, missingRole), nil
		}
		why, err := s.unresolvedTargetFloor(ctx, assets)
		if err != nil || why != "" {
			return why, err
		}
	}
	return blastLowerBoundFor(dir, seed, assets), nil
}
