package correlate

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type stagedDNSTarget struct{ id, kind string }

func dnsValueKey(value string) string {
	if net.ParseIP(value) != nil {
		return "ip:" + value
	}
	return "domain:" + dnsValueDomain(value)
}

// dnsTargetKeys are the values a record can resolve to this asset by.
func dnsTargetKeys(a asset.Asset) []string {
	var keys []string
	for _, ip := range splitValues(a.PublicIP) {
		keys = append(keys, "ip:"+ip)
	}
	if a.Domain != "" {
		keys = append(keys, "domain:"+strings.ToLower(strings.TrimSuffix(a.Domain, ".")))
	}
	return keys
}

// changedDNSKeys returns the values the changed resolution targets carry in
// the snapshot. While no record changed, the target list of every other value
// is what it was: a list changes only when a row carrying its value does. The
// value a target carried before its change is not known; its edge ages out.
func changedDNSKeys(ctx context.Context, snapshot stagedView, changed map[string]bool, limits StagedViewLimits) (map[string]bool, error) {
	types := make([]string, 0, len(dnsPointsToTargetTypes))
	for kind := range dnsPointsToTargetTypes {
		types = append(types, kind)
	}
	keys := make(map[string]bool)
	err := snapshot.Read(ctx, types, nil, limits.PageRows, limits.PageBytes, func(page []asset.Asset) error {
		for _, a := range page {
			if !changed[a.ID] {
				continue
			}
			for _, key := range dnsTargetKeys(a) {
				keys[key] = true
			}
		}
		return nil
	})
	return keys, err
}

// stageDNSTargets completes, for each value a changed target carries and some
// record wants, the list of target rows carrying it, so the cap ranks the same
// rows a full sweep ranks. Complete types are in the snapshot already.
func stageDNSTargets(ctx context.Context, loader stagedViewLoader, snapshot stagedView, changed map[string]bool, complete []string, limits StagedViewLimits) error {
	keys, err := changedDNSKeys(ctx, snapshot, changed, limits)
	if err != nil || len(keys) == 0 {
		return err
	}
	var wanted []string
	err = snapshot.Read(ctx, []string{"dns_record"}, nil, limits.PageRows, limits.PageBytes, func(page []asset.Asset) error {
		for _, record := range page {
			for _, value := range splitValues(record.Metadata["values"]) {
				if key := dnsValueKey(value); keys[key] {
					wanted = append(wanted, key)
					delete(keys, key)
				}
			}
		}
		return nil
	})
	if err != nil || len(wanted) == 0 {
		return err
	}
	var types []string
	for _, kind := range correlationTypes {
		if dnsPointsToTargetTypes[kind] && !slices.Contains(complete, kind) {
			types = append(types, kind)
		}
	}
	return loader.StageReferencing(ctx, snapshot, types, stagedReference{kind: refDNSValue, ids: wanted})
}

// Keep the same global smallest-ID target cap as DNSPointsTo, applied like it
// to target types only. Collect wanted values first, scan the target types
// once, then replay records. Paging targets independently would apply the cap
// once per page and change topology.
//
// A non-nil changed limits resolution to the values those targets carry, the
// only values whose rows stageDNSTargets made complete in a partial snapshot.
func (s *Service) runStagedDNS(ctx context.Context, snapshot stagedView, changed map[string]bool) error {
	var only map[string]bool
	if changed != nil {
		var err error
		if only, err = changedDNSKeys(ctx, snapshot, changed, *s.staged); err != nil {
			return err
		}
	}
	targets := make(map[string][]stagedDNSTarget)
	var used int64
	charge := func(bytes int64) error {
		if used+bytes > s.staged.ContextBytes {
			return fmt.Errorf("DNS matching index: %w", ErrStagedBudget)
		}
		used += bytes
		return nil
	}
	read := func(types []string, consume func([]asset.Asset) error) error {
		return snapshot.Read(ctx, types, nil, s.staged.PageRows, s.staged.PageBytes, consume)
	}
	if err := read([]string{"dns_record"}, func(page []asset.Asset) error {
		for _, record := range page {
			for _, value := range splitValues(record.Metadata["values"]) {
				key := dnsValueKey(value)
				if only != nil && !only[key] {
					continue
				}
				if _, exists := targets[key]; !exists {
					if err := charge(int64(len(key) + 96)); err != nil {
						return err
					}
					targets[key] = nil
				}
			}
		}
		return nil
	}); err != nil {
		return err
	}
	add := func(key string, a asset.Asset) error {
		list, wanted := targets[key]
		if !wanted {
			return nil
		}
		candidate := stagedDNSTarget{a.ID, a.Type}
		position, _ := slices.BinarySearchFunc(list, candidate, func(a, b stagedDNSTarget) int { return strings.Compare(a.id, b.id) })
		if position >= maxDNSTargetsPerValue {
			return nil
		}
		bytes := int64(len(a.ID) + len(a.Type) + 96)
		if len(list) == maxDNSTargetsPerValue {
			last := list[len(list)-1]
			bytes -= int64(len(last.id) + len(last.kind) + 96)
		}
		if err := charge(bytes); err != nil {
			return err
		}
		if len(list) < maxDNSTargetsPerValue {
			list = append(list, stagedDNSTarget{})
		}
		copy(list[position+1:], list[position:len(list)-1])
		list[position] = candidate
		targets[key] = list
		return nil
	}
	if len(targets) == 0 {
		return nil
	}
	var types []string
	for _, kind := range correlationTypes {
		if dnsPointsToTargetTypes[kind] {
			types = append(types, kind)
		}
	}
	if err := read(types, func(page []asset.Asset) error {
		for _, a := range page {
			for _, key := range dnsTargetKeys(a) {
				if err := add(key, a); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return read([]string{"dns_record"}, func(page []asset.Asset) error {
		for _, record := range page {
			for _, value := range splitValues(record.Metadata["values"]) {
				for _, target := range targets[dnsValueKey(value)] {
					if err := ctx.Err(); err != nil {
						return err
					}
					if err := snapshot.StageEdges([]asset.Edge{dnsResolutionEdge(record.ID, target.id, target.kind, value)}); err != nil {
						return err
					}
				}
			}
		}
		return nil
	})
}
