package correlate

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// runStagedSGAllows replays SecurityGroupAllows over every security group and
// only the EC2 instances a single-host rule names. The rule reads an instance
// solely through hostCIDRInstances, so an instance no /32 or /128 names adds
// no edge: loading every instance as complete context charged the whole fleet
// to the context budget and refused the rule on a large estate.
func (s *Service) runStagedSGAllows(ctx context.Context, snapshot stagedView, rule Rule, runner stagedRunner) error {
	input, err := s.readStagedContext(ctx, snapshot, rule, []string{"security_group"}, nil)
	if err != nil {
		return err
	}
	hosts := hostCIDRAddresses(input)
	if len(hosts) == 0 {
		return runner.run(rule, input)
	}
	var used int64
	for _, sg := range input {
		bytes, err := sourceRowBytes(sg, sg.Metadata)
		if err != nil {
			return err
		}
		used += bytes
	}
	err = snapshot.Read(ctx, []string{"ec2_instance"}, nil, s.staged.PageRows, s.staged.PageBytes, func(page []asset.Asset) error {
		for _, a := range page {
			if !holdsAnyAddress(a, hosts) {
				continue
			}
			bytes, err := sourceRowBytes(a, a.Metadata)
			if err != nil {
				return err
			}
			if used += bytes; used > s.staged.ContextBytes {
				return fmt.Errorf("security group host context: %w", ErrStagedBudget)
			}
			input = append(input, a)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return runner.run(rule, input)
}

// hostCIDRAddresses are the addresses the single-host CIDRs of the groups'
// ingress rules name, spelled as hostCIDRInstances looks them up.
func hostCIDRAddresses(sgs []asset.Asset) map[string]bool {
	out := map[string]bool{}
	for _, sg := range sgs {
		for _, r := range parseIngress(sg.Metadata["ingress"]) {
			for _, c := range r.CIDRs {
				if p, err := netip.ParsePrefix(c); err == nil && p.Bits() == p.Addr().BitLen() {
					out[p.Addr().String()] = true
				}
			}
		}
	}
	return out
}

// holdsAnyAddress reports whether one of a's public IPs, split as the
// graph's public-IP index splits them, is in addrs.
func holdsAnyAddress(a asset.Asset, addrs map[string]bool) bool {
	for _, ip := range splitValues(a.PublicIP) {
		if addrs[ip] {
			return true
		}
	}
	return false
}
