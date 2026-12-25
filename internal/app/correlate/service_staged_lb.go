package correlate

import (
	"context"
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// lbTargetTypes are the LoadBalancerRouting input types a target group may
// name (tgTargets): read in pages and kept only when a group names the row.
var lbTargetTypes = []string{"ecs_service", "ec2_instance", "lambda_function"}

// runStagedLBRouting replays LoadBalancerRouting over every target group,
// load balancer and security group, and only the services, instances and
// functions a target group names. Loading every instance as complete context
// charged the whole fleet to the context budget and refused the rule on a
// large estate.
func (s *Service) runStagedLBRouting(ctx context.Context, snapshot stagedView, rule Rule, runner stagedRunner) error {
	input, err := s.readStagedContext(ctx, snapshot, rule, []string{"load_balancer", "lb_target_group", "security_group"}, nil)
	if err != nil {
		return err
	}
	named := lbNamedTargets(input)
	if named.empty() {
		return runner.run(rule, input)
	}
	var used int64
	for _, a := range input {
		bytes, err := sourceRowBytes(a, a.Metadata)
		if err != nil {
			return err
		}
		used += bytes
	}
	err = snapshot.Read(ctx, lbTargetTypes, nil, s.staged.PageRows, s.staged.PageBytes, func(page []asset.Asset) error {
		for _, a := range page {
			if !named.names(a) {
				continue
			}
			bytes, err := sourceRowBytes(a, a.Metadata)
			if err != nil {
				return err
			}
			if used += bytes; used > s.staged.ContextBytes {
				return fmt.Errorf("load balancer target context: %w", ErrStagedBudget)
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

// lbTargetNames are the rows the target groups of a snapshot can resolve to,
// keyed as tgTargets and indexLBRouting key them.
type lbTargetNames struct {
	groups    map[string]bool
	instances map[string]bool
	ips       map[privateIPKey]bool
	functions map[string]bool
}

func (n lbTargetNames) empty() bool { return len(n.groups) == 0 }

// lbNamedTargets collects, from the target groups among rows, every id and
// address their targets name.
func lbNamedTargets(rows []asset.Asset) lbTargetNames {
	n := lbTargetNames{groups: map[string]bool{}, instances: map[string]bool{}, ips: map[privateIPKey]bool{}, functions: map[string]bool{}}
	for _, tg := range rows {
		if tg.Type != "lb_target_group" {
			continue
		}
		n.groups[tg.ID] = true
		for _, id := range splitValues(tg.Metadata["targets"]) {
			switch tg.Metadata["target_type"] {
			case "instance":
				n.instances[id] = true
			case "ip":
				if vpc := tg.Metadata["vpc_id"]; vpc != "" && !strings.HasSuffix(id, "@all") {
					n.ips[privateIPKey{account: tg.AccountID, vpc: vpc, ip: id}] = true
				}
			case "lambda":
				n.functions[unqualifiedLambdaARN(id)] = true
			}
		}
	}
	return n
}

// names reports whether some target group can resolve to a.
func (n lbTargetNames) names(a asset.Asset) bool {
	switch a.Type {
	case "ecs_service":
		for _, tg := range splitValues(a.Metadata["target_groups"]) {
			if n.groups[tg] {
				return true
			}
		}
	case "ec2_instance":
		if n.instances[a.ID] {
			return true
		}
		if vpc := a.Metadata["vpc_id"]; vpc != "" {
			for _, ip := range splitValues(a.PrivateIP) {
				if n.ips[privateIPKey{account: a.AccountID, vpc: vpc, ip: ip}] {
					return true
				}
			}
		}
	case "lambda_function":
		return n.functions[a.ID]
	}
	return false
}
