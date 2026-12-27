package correlate

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

const (
	testLB  = "arn:aws:elasticloadbalancing:eu-west-1:111111111111:loadbalancer/app/web/1"
	testNLB = "arn:aws:elasticloadbalancing:eu-west-1:111111111111:loadbalancer/net/edge/2"
	testTG  = "arn:aws:elasticloadbalancing:eu-west-1:111111111111:targetgroup/web/1"
	testTG2 = "arn:aws:elasticloadbalancing:eu-west-1:111111111111:targetgroup/admin/2"
	testFn  = "arn:aws:lambda:eu-west-1:111111111111:function:api"
)

func lbAsset(id, lbType, sgs, forwarding string) asset.Asset {
	meta := map[string]string{"type": lbType, "security_groups": sgs, "public": "true", "public_access": asset.PublicAccessPossible}
	if forwarding != "" {
		meta["listener_forwarding"] = forwarding
	}
	return asset.Asset{ID: id, Type: "load_balancer", Metadata: meta}
}

func tgAsset(id, targetType, targets, lbs string) asset.Asset {
	return asset.Asset{ID: id, Type: "lb_target_group", Metadata: map[string]string{
		"target_type": targetType, "targets": targets, "load_balancer_arns": lbs}}
}

func sgWithIngress(id, ingress string) asset.Asset {
	return asset.Asset{ID: id, Type: "security_group", Metadata: map[string]string{"ingress": ingress}}
}

func routes(g Graph) map[string]string {
	out := map[string]string{}
	for e := range (LoadBalancerRouting{}).Edges(g) {
		out[e.SrcID+"->"+e.DstID] = e.Properties["listener_ports"]
	}
	return out
}

// AWS registers Lambda and ALB targets with AvailabilityZone "all", so the
// collector writes them "<arn>@all". Looking the ARN up with the suffix on
// missed every one: an NLB in front of an ALB, or an ALB in front of a
// function, drew no edge and the target read measured unreachable.
func TestLoadBalancerRouting_AllZoneARNTargets(t *testing.T) {
	const alb = "arn:aws:elasticloadbalancing:eu-west-1:111111111111:loadbalancer/app/inner/3"
	for _, tc := range []struct {
		name, targetType, target, want string
		dst                            asset.Asset
	}{
		{"alb", "alb", alb + "@all", alb, asset.Asset{ID: alb, Type: "load_balancer"}},
		{"lambda", "lambda", testFn + "@all", testFn, asset.Asset{ID: testFn, Type: "lambda_function"}},
		{"qualified lambda", "lambda", testFn + ":live@all", testFn, asset.Asset{ID: testFn, Type: "lambda_function"}},
		{"plain lambda", "lambda", testFn, testFn, asset.Asset{ID: testFn, Type: "lambda_function"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := NewGraph([]asset.Asset{
				lbAsset(testNLB, "network", "sg-0lb",
					`[{"port":443,"protocol":"TCP","forward":"open","target_groups":["`+testTG+`"]}]`),
				sgWithIngress("sg-0lb", `[{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["0.0.0.0/0"]}]`),
				tgAsset(testTG, tc.targetType, tc.target, testNLB),
				tc.dst,
			})
			require.Equal(t, map[string]string{testNLB + "->" + tc.want: "443"}, routes(g))
		})
	}
}

// No collector read target registrations, so nothing linked a load balancer
// to the instances, IPs and Lambdas behind it: they read measured unreachable.
func TestLoadBalancerRouting_RegisteredTargets(t *testing.T) {
	g := NewGraph([]asset.Asset{
		lbAsset(testLB, "application", "sg-0lb",
			`[{"port":443,"protocol":"HTTPS","forward":"open","target_groups":["`+testTG+`","`+testTG2+`","arn:tg/fn"]}]`),
		sgWithIngress("sg-0lb", `[{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["0.0.0.0/0"]}]`),
		tgAsset(testTG, "instance", "i-0web,i-0gone", testLB),
		withMeta(tgAsset(testTG2, "ip", "10.0.1.5,10.0.9.9", testLB), "vpc_id", "vpc-0a"),
		tgAsset("arn:tg/fn", "lambda", testFn+":live", testLB),
		tgAsset("arn:tg/idle", "instance", "i-0idle", testLB),
		{ID: "i-0idle", Type: "ec2_instance"},
		{ID: "i-0web", Type: "ec2_instance"},
		{ID: "i-0ip", Type: "ec2_instance", PrivateIP: "10.0.1.5", Metadata: map[string]string{"vpc_id": "vpc-0a"}},
		{ID: testFn, Type: "lambda_function"},
		{ID: "arn:aws:ecs:eu-west-1:111111111111:service/prod/api", Type: "ecs_service", Metadata: map[string]string{"target_groups": testTG}},
	})
	require.Equal(t, map[string]string{
		testLB + "->i-0web":    "443",
		testLB + "->i-0ip":     "443",
		testLB + "->" + testFn: "443",
		testLB + "->arn:aws:ecs:eu-west-1:111111111111:service/prod/api": "443",
	}, routes(g), "an unknown instance, an IP no instance holds and a group no listener forwards to add nothing")
}

// A staged sweep reads only the targets a group names. Loading every instance,
// service and function as the rule's complete context refused it on a fleet
// larger than the context budget (100k instances: 37 MB against 16 MiB).
func TestStagedLoadBalancerRouting_LoadsOnlyNamedTargets(t *testing.T) {
	rows := []asset.Asset{
		lbAsset(testLB, "application", "sg-0lb",
			`[{"port":443,"protocol":"HTTPS","forward":"open","target_groups":["`+testTG+`","`+testTG2+`","arn:tg/fn"]}]`),
		sgWithIngress("sg-0lb", `[{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["0.0.0.0/0"]}]`),
		tgAsset(testTG, "instance", "i-0web", testLB),
		withMeta(tgAsset(testTG2, "ip", "10.0.1.5", testLB), "vpc_id", "vpc-0a"),
		tgAsset("arn:tg/fn", "lambda", testFn+":live", testLB),
		{ID: "i-0web", Type: "ec2_instance"},
		{ID: "i-0ip", Type: "ec2_instance", PrivateIP: "10.0.1.5", Metadata: map[string]string{"vpc_id": "vpc-0a"}},
		{ID: testFn, Type: "lambda_function"},
		{ID: "arn:aws:ecs:eu-west-1:111111111111:service/prod/api", Type: "ecs_service", Metadata: map[string]string{"target_groups": testTG}},
	}
	for i := range 400 {
		rows = append(rows, asset.Asset{ID: fmt.Sprintf("i-pad-%04d", i), Type: "ec2_instance", PrivateIP: "10.0.1.5",
			Metadata: map[string]string{"vpc_id": "vpc-0other", "payload": strings.Repeat("x", 512)}})
	}

	full := &fakeWriter{}
	_, err := NewService(&fakeLoader{assets: rows}, full, []Rule{LoadBalancerRouting{}}).Correlate(context.Background())
	require.NoError(t, err)

	limits := DefaultStagedViewLimits()
	limits.PageRows, limits.ContextBytes = 50, 64<<10 // every instance together is over 200 KiB
	staged := &fakeWriter{}
	_, err = NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}, staged, []Rule{LoadBalancerRouting{}}).
		WithStagedViews(limits).Correlate(context.Background())
	require.NoError(t, err)
	keys := func(edges []asset.Edge) []string {
		out := make([]string, 0, len(edges))
		for _, e := range edges {
			out = append(out, edgeKey(e))
		}
		return out
	}
	require.ElementsMatch(t, keys(full.got), keys(staged.got))
	require.ElementsMatch(t, []string{
		testLB + "|routes_to|i-0web", testLB + "|routes_to|i-0ip", testLB + "|routes_to|" + testFn,
		testLB + "|routes_to|arn:aws:ecs:eu-west-1:111111111111:service/prod/api",
	}, keys(staged.got))
}

// The regression: a service reached only through a listener on a port the
// balancer's groups never admit still had an Accesses edge, so it read as
// one hop behind an internet-facing ALB.
func TestLoadBalancerRouting_ListenerPortTheGroupsDoNotAdmit(t *testing.T) {
	g := NewGraph([]asset.Asset{
		lbAsset(testLB, "application", "sg-0lb", `[
			{"port":443,"protocol":"HTTPS","forward":"open","target_groups":["`+testTG+`"]},
			{"port":8001,"protocol":"HTTP","forward":"open","target_groups":["`+testTG2+`"]}]`),
		sgWithIngress("sg-0lb", `[{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["0.0.0.0/0"]}]`),
		tgAsset(testTG, "instance", "i-0web", testLB),
		tgAsset(testTG2, "instance", "i-0admin", testLB),
		{ID: "i-0web", Type: "ec2_instance"},
		{ID: "i-0admin", Type: "ec2_instance"},
	})
	require.Equal(t, map[string]string{testLB + "->i-0web": "443"}, routes(g))
}

// Unread listeners or groups are unknown, never unreachable; an NLB with no
// security groups filters nothing.
func TestLoadBalancerRouting_UnknownKeepsTheEdge(t *testing.T) {
	targets := []asset.Asset{tgAsset(testTG, "instance", "i-0web", testLB+","+testNLB), {ID: "i-0web", Type: "ec2_instance"}}
	for _, tc := range []struct {
		name string
		lbs  []asset.Asset
		want map[string]string
	}{
		{"listeners unread", []asset.Asset{lbAsset(testLB, "application", "sg-0lb", "")},
			map[string]string{testLB + "->i-0web": "unknown"}},
		{"security group unread", []asset.Asset{lbAsset(testLB, "application", "sg-0unread",
			`[{"port":443,"protocol":"HTTPS","forward":"open","target_groups":["`+testTG+`"]}]`)},
			map[string]string{testLB + "->i-0web": "unknown"}},
		{"NLB without security groups", []asset.Asset{lbAsset(testNLB, "network", "",
			`[{"port":443,"protocol":"TCP","forward":"open","target_groups":["`+testTG+`"]}]`)},
			map[string]string{testNLB + "->i-0web": "443"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, routes(NewGraph(slices.Concat(tc.lbs, targets))))
		})
	}
}

// The regression: an IP target matched a private address in any VPC of any
// account, so two VPCs reusing 10.0.1.0/24 linked a balancer to an instance
// it cannot reach. An "@all" target lies outside the group's VPC.
func TestLoadBalancerRouting_IPTargetsStayInTheirVPC(t *testing.T) {
	tg := tgAsset(testTG, "ip", "10.0.1.5,10.0.1.6@all", testLB)
	tg.AccountID = "111111111111"
	tg.Metadata["vpc_id"] = "vpc-0a"
	g := NewGraph([]asset.Asset{
		lbAsset(testLB, "application", "sg-0lb", `[{"port":443,"protocol":"HTTPS","forward":"open","target_groups":["`+testTG+`"]}]`),
		sgWithIngress("sg-0lb", `[{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["0.0.0.0/0"]}]`),
		tg,
		{ID: "i-0here", Type: "ec2_instance", AccountID: "111111111111", PrivateIP: "10.0.1.5", Metadata: map[string]string{"vpc_id": "vpc-0a"}},
		{ID: "i-0othervpc", Type: "ec2_instance", AccountID: "111111111111", PrivateIP: "10.0.1.5", Metadata: map[string]string{"vpc_id": "vpc-0b"}},
		{ID: "i-0otheraccount", Type: "ec2_instance", AccountID: "222222222222", PrivateIP: "10.0.1.5", Metadata: map[string]string{"vpc_id": "vpc-0a"}},
		{ID: "i-0peered", Type: "ec2_instance", AccountID: "111111111111", PrivateIP: "10.0.1.6", Metadata: map[string]string{"vpc_id": "vpc-0a"}},
	})
	require.Equal(t, map[string]string{testLB + "->i-0here": "443"}, routes(g))
}

// The live bug: an EKS pod's address is a secondary address (or within a
// delegated prefix) on its node's ENI, and only the primary was matched, so
// no IP target of an aws-load-balancer-controller group resolved.
func TestLoadBalancerRouting_IPTargetsResolveToTheNodeHoldingThem(t *testing.T) {
	tg := tgAsset(testTG, "ip", "10.12.125.233,10.12.200.7,10.12.99.1", testNLB)
	tg.AccountID = "111111111111"
	tg.Metadata["vpc_id"] = "vpc-0a"
	node := func(id, primary, ips, prefixes string) asset.Asset {
		return asset.Asset{ID: id, Type: "ec2_instance", AccountID: "111111111111", PrivateIP: primary,
			Metadata: map[string]string{"vpc_id": "vpc-0a", "private_ips": ips, "ipv4_prefixes": prefixes}}
	}
	all := []asset.Asset{
		lbAsset(testNLB, "network", "", `[{"port":443,"protocol":"TCP","forward":"open","target_groups":["`+testTG+`"]}]`),
		tg,
		node("i-0secondary", "10.12.0.4", "10.12.0.4,10.12.125.233", ""),
		node("i-0prefix", "10.12.0.5", "10.12.0.5", "10.12.200.0/28"),
		node("i-0other", "10.12.0.6", "10.12.0.6", ""),
	}
	want := map[string]string{testNLB + "->i-0secondary": "443", testNLB + "->i-0prefix": "443"}
	require.Equal(t, want, routes(NewGraph(all)))

	// The staged path loads only the instances a group names, by the same rule.
	named := lbNamedTargets(all[:2])
	for _, a := range all[2:] {
		require.Equal(t, a.ID != "i-0other", named.names(a), a.ID)
	}
}

// Unread registrations: the group's instance targets get no edge this sweep
// (the last sweep's edges stay readable for the freshness window, and the
// reach overlay serves what the group may hold as unknown), while the ECS
// service registered through its own target_groups keeps its edge.
func TestLoadBalancerRouting_UnreadTargets(t *testing.T) {
	tg := tgAsset(testTG, "instance", "", testLB)
	delete(tg.Metadata, "targets")
	g := NewGraph([]asset.Asset{
		lbAsset(testLB, "application", "sg-0lb", `[{"port":443,"protocol":"HTTPS","forward":"open","target_groups":["`+testTG+`"]}]`),
		sgWithIngress("sg-0lb", `[{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["0.0.0.0/0"]}]`),
		tg,
		{ID: "i-0web", Type: "ec2_instance"},
		{ID: "svc", Type: "ecs_service", Metadata: map[string]string{"target_groups": testTG}},
	})
	require.Equal(t, map[string]string{testLB + "->svc": "443"}, routes(g))
}

// The audit bug: a Classic Load Balancer's registered instances were never
// read, so an internet-facing classic ingress had no Accesses edge and the
// nodes behind it read measured unreachable. Its registrations now route like
// a target group's, gated on a listener its groups admit; unread listeners
// keep the edge as unknown, and an unread instances key draws nothing.
func TestLoadBalancerRouting_ClassicInstances(t *testing.T) {
	const clb = "arn:aws:elasticloadbalancing:eu-west-1:111111111111:loadbalancer/ingress"
	classic := func(listeners, instances *string) asset.Asset {
		a := lbAsset(clb, "classic", "sg-0lb", "")
		if listeners != nil {
			a.Metadata["listeners"] = *listeners
		}
		if instances != nil {
			a.Metadata["instances"] = *instances
		}
		return a
	}
	str := func(s string) *string { return &s }
	nodes := []asset.Asset{
		sgWithIngress("sg-0lb", `[{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["0.0.0.0/0"]}]`),
		{ID: "i-0a", Type: "ec2_instance"}, {ID: "i-0b", Type: "ec2_instance"},
	}
	for _, tc := range []struct {
		name string
		lb   asset.Asset
		want map[string]string
	}{
		{"admitted listener", classic(str("TCP:80,TCP:443"), str("i-0a,i-0b,i-0gone")),
			map[string]string{clb + "->i-0a": "443", clb + "->i-0b": "443"}},
		{"no admitted listener", classic(str("TCP:15021"), str("i-0a")), map[string]string{}},
		{"listeners unread", classic(nil, str("i-0a")), map[string]string{clb + "->i-0a": "unknown"}},
		{"malformed listeners", classic(str("TCP"), str("i-0a")), map[string]string{clb + "->i-0a": "unknown"}},
		{"no registered instance", classic(str("TCP:443"), str("")), map[string]string{}},
		{"registrations unread", classic(str("TCP:443"), nil), map[string]string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, routes(NewGraph(append([]asset.Asset{tc.lb}, nodes...))))
		})
	}

	// The staged path loads the instances a classic balancer names.
	named := lbNamedTargets([]asset.Asset{classic(str("TCP:443"), str("i-0a"))})
	require.False(t, named.empty())
	require.True(t, named.names(asset.Asset{ID: "i-0a", Type: "ec2_instance"}))
	require.False(t, named.names(asset.Asset{ID: "i-0b", Type: "ec2_instance"}))
}
