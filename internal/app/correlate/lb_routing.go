package correlate

import (
	"encoding/json"
	"iter"
	"slices"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// EdgeRoutesTo is a load balancer (or k8s ingress) forwarding to a target.
const EdgeRoutesTo = "routes_to"

// LoadBalancerRouting emits load_balancer -[routes_to]-> target for what an
// AWS load balancer actually forwards to: the ECS services registered in its
// target groups (ecs_service target_groups), the instances, IPs, Lambda
// functions and ALBs registered as targets (lb_target_group targets), and the
// instances registered with a Classic Load Balancer (its instances key).
//
// A group only receives traffic through a listener that forwards to it, and
// that listener only receives traffic its security groups admit. So an edge
// is emitted when some listener forwarding to the group is on a port the
// balancer's groups admit from some source. An unread listener list, an
// unread group or an NLB with no security groups keeps the edge: unknown is
// never "unreachable". A group no read listener forwards to, or forwarded to
// only on ports no group admits, gets none.
type LoadBalancerRouting struct{}

func (LoadBalancerRouting) Name() string { return "lb_routing" }

func (LoadBalancerRouting) InterestedIn() []string {
	return []string{"load_balancer", "lb_target_group", "ecs_service", "ec2_instance", "lambda_function", "security_group"}
}

func (r LoadBalancerRouting) Correlate(g Graph) []asset.Edge { return slices.Collect(r.Edges(g)) }

func (LoadBalancerRouting) Edges(g Graph) iter.Seq[asset.Edge] {
	return func(yield func(asset.Edge) bool) {
		for _, tg := range g.lbRouting.targetGroups {
			targets := tgTargets(g, tg)
			if len(targets) == 0 {
				continue
			}
			for _, lbID := range splitValues(tg.Metadata["load_balancer_arns"]) {
				lb, ok := g.AssetByID(lbID)
				if !ok || lb.Type != "load_balancer" {
					continue
				}
				listeners, known := lbListenersForwardingTo(lb, tg.ID)
				if known && len(listeners) == 0 {
					continue
				}
				admitted, sgKnown := lbAdmittedListeners(g, lb, listeners)
				if known && sgKnown && len(admitted) == 0 {
					continue
				}
				ports := "unknown"
				if known && sgKnown {
					ports = listenerPortList(admitted)
				}
				for _, t := range targets {
					if !yield(asset.Edge{
						SrcID: lb.ID, SrcType: lb.Type,
						DstID: t.ID, DstType: t.Type,
						EdgeType: EdgeRoutesTo,
						Properties: map[string]string{
							"origin":         edgeOrigin,
							"rule":           "lb_routing",
							"target_group":   tg.ID,
							"listener_ports": ports,
						},
					}) {
						return
					}
				}
			}
		}
		for _, lb := range g.lbRouting.classic {
			for _, e := range classicRoutes(g, lb) {
				if !yield(e) {
					return
				}
			}
		}
	}
}

// classicRoutes are a Classic Load Balancer's routes_to edges: one to each
// inventoried instance registered with it, gated like a target group's on a
// listener its security groups admit. A balancer whose registrations were not
// read (no instances key) gets none; the blast walk and the reach overlay
// read it as forwarding to unknown backends.
func classicRoutes(g Graph, lb asset.Asset) []asset.Edge {
	ids := splitValues(lb.Metadata["instances"])
	if len(ids) == 0 {
		return nil
	}
	listeners, known := classicListeners(lb)
	if known && len(listeners) == 0 {
		return nil
	}
	admitted, sgKnown := lbAdmittedListeners(g, lb, listeners)
	if known && sgKnown && len(admitted) == 0 {
		return nil
	}
	ports := "unknown"
	if known && sgKnown {
		ports = listenerPortList(admitted)
	}
	var out []asset.Edge
	for _, id := range ids {
		t, ok := g.AssetByID(id)
		if !ok || t.Type != "ec2_instance" {
			continue
		}
		out = append(out, asset.Edge{
			SrcID: lb.ID, SrcType: lb.Type,
			DstID: t.ID, DstType: t.Type,
			EdgeType: EdgeRoutesTo,
			Properties: map[string]string{
				"origin":         edgeOrigin,
				"rule":           "lb_routing",
				"listener_ports": ports,
			},
		})
	}
	return out
}

// classicListeners decodes a Classic Load Balancer's listeners key
// ("PROTO:port,..."). known is false when the key is absent or malformed.
func classicListeners(lb asset.Asset) (listeners []lbListener, known bool) {
	raw, ok := lb.Metadata["listeners"]
	if !ok {
		return nil, false
	}
	for _, ref := range splitValues(raw) {
		proto, port, ok := strings.Cut(ref, ":")
		n, err := strconv.ParseInt(port, 10, 32)
		if !ok || err != nil {
			return nil, false
		}
		listeners = append(listeners, lbListener{Port: int32(n), Protocol: proto})
	}
	return listeners, true
}

// lbRoutingIndex holds the inputs LoadBalancerRouting joins.
type lbRoutingIndex struct {
	targetGroups []asset.Asset            // lb_target_group, in view order
	classic      []asset.Asset            // Classic Load Balancers, in view order
	servicesByTG map[string][]asset.Asset // target group ARN → ecs_service registered in it
	instanceIPs  asset.PrivateAddrIndex   // (account, VPC, private IPv4) → instance ids
}

// indexLBRouting files one asset into the routing index (called by NewGraph).
func indexLBRouting(g *Graph, a asset.Asset) {
	idx := &g.lbRouting
	switch a.Type {
	case "lb_target_group":
		idx.targetGroups = append(idx.targetGroups, a)
	case "load_balancer":
		if a.Metadata["type"] == "classic" { // the correlation view carries no provider
			idx.classic = append(idx.classic, a)
		}
	case "ecs_service":
		for _, tg := range splitValues(a.Metadata["target_groups"]) {
			if idx.servicesByTG == nil {
				idx.servicesByTG = map[string][]asset.Asset{}
			}
			idx.servicesByTG[tg] = append(idx.servicesByTG[tg], a)
		}
	case "ec2_instance":
		idx.instanceIPs.Add(a.ID, a.AccountID, a.Metadata["vpc_id"], a.PrivateIP,
			a.Metadata["private_ips"], a.Metadata["ipv4_prefixes"])
	}
}

// tgTargets resolves a target group to the inventory assets it forwards to.
// An IP target is matched, in the group's own account and VPC only, to the
// instance whose network interfaces hold the address: its primary, a
// secondary address (an EKS pod's, from the VPC CNI) or a delegated prefix.
// One that is no instance's (an awsvpc ECS task, a Fargate pod) resolves to
// nothing here: the ECS service is reached through its own target_groups, and
// the reach overlay serves the instances in the group's VPC as unknown
// (graphstore/reach_targets.go). One registered with AvailabilityZone "all"
// ("@all") lies outside the group's VPC, and a group with no recorded VPC
// places no address, so neither is resolved. A Lambda or ALB target carries
// "@all" too (AWS registers both with AvailabilityZone "all"); it names the
// asset by ARN, so the suffix is dropped before the lookup.
func tgTargets(g Graph, tg asset.Asset) []asset.Asset {
	out := slices.Clone(g.lbRouting.servicesByTG[tg.ID])
	for _, id := range splitValues(tg.Metadata["targets"]) {
		switch tg.Metadata["target_type"] {
		case "instance":
			if a, ok := g.AssetByID(id); ok && a.Type == "ec2_instance" {
				out = append(out, a)
			}
		case "ip":
			if vpc := tg.Metadata["vpc_id"]; vpc != "" && !strings.HasSuffix(id, "@all") {
				for _, iid := range g.lbRouting.instanceIPs.Owners(tg.AccountID, vpc, id) {
					if a, ok := g.AssetByID(iid); ok {
						out = append(out, a)
					}
				}
			}
		case "lambda":
			if a, ok := g.AssetByID(unqualifiedLambdaARN(id)); ok && a.Type == "lambda_function" {
				out = append(out, a)
			}
		case "alb":
			if a, ok := g.AssetByID(strings.TrimSuffix(id, "@all")); ok && a.Type == "load_balancer" {
				out = append(out, a)
			}
		}
	}
	return out
}

// unqualifiedLambdaARN drops the collector's "@all" suffix and an alias or
// version from a function ARN: the function asset is keyed by the unqualified
// ARN.
func unqualifiedLambdaARN(arn string) string {
	arn = strings.TrimSuffix(arn, "@all")
	if parts := strings.Split(arn, ":"); len(parts) > 7 {
		return strings.Join(parts[:7], ":")
	}
	return arn
}

// lbListener mirrors one entry of the AWS collector's listener_forwarding
// (collect/aws/elb_forwarding.go). Kept local so correlate does not import the
// collector package.
type lbListener struct {
	Port         int32    `json:"port"`
	Protocol     string   `json:"protocol"`
	Forward      string   `json:"forward"`
	TargetGroups []string `json:"target_groups"`
}

// Listener forwarding classes (collect/aws/elb_forwarding.go).
const (
	lbForwardOpen  = "open"
	lbForwardGated = "gated"
)

// lbListeners decodes a balancer's listener_forwarding. known is false when
// the key is absent or malformed: the listeners were not all read.
func lbListeners(lb asset.Asset) (listeners []lbListener, known bool) {
	raw, ok := lb.Metadata["listener_forwarding"]
	if !ok {
		return nil, false
	}
	if err := json.Unmarshal([]byte(raw), &listeners); err != nil {
		return nil, false
	}
	return listeners, true
}

// lbListenersForwardingTo returns the listeners that forward to target group
// tgID, open or gated.
func lbListenersForwardingTo(lb asset.Asset, tgID string) ([]lbListener, bool) {
	all, known := lbListeners(lb)
	var out []lbListener
	for _, l := range all {
		if slices.Contains(l.TargetGroups, tgID) {
			out = append(out, l)
		}
	}
	return out, known
}

// lbAdmittedListeners returns the listeners whose port the balancer's security
// groups admit from any source. sgKnown is false when a group was not read, or
// an ALB lists none (not an observation AWS can return); an NLB with no
// security groups filters nothing, so every listener is admitted.
func lbAdmittedListeners(g Graph, lb asset.Asset, listeners []lbListener) (admitted []lbListener, sgKnown bool) {
	sgs, known, filtered := lbSecurityGroups(g, lb)
	if !known {
		return listeners, false
	}
	if !filtered {
		return listeners, true
	}
	for _, l := range listeners {
		if slices.ContainsFunc(sgs, func(sg asset.Asset) bool {
			return slices.ContainsFunc(parseIngress(sg.Metadata["ingress"]), func(r ingressRule) bool { return ruleCoversListener(r, l) })
		}) {
			admitted = append(admitted, l)
		}
	}
	return admitted, true
}

// lbSecurityGroups returns the balancer's read security groups. filtered is
// false for an NLB with none, whose listeners every source reaches.
func lbSecurityGroups(g Graph, lb asset.Asset) (sgs []asset.Asset, known, filtered bool) {
	ids := splitValues(lb.Metadata["security_groups"])
	if len(ids) == 0 {
		return nil, lb.Metadata["type"] == "network", false
	}
	for _, id := range ids {
		sg, ok := g.SecurityGroup(id)
		if !ok || !sgIngressObserved(sg) {
			return nil, false, true
		}
		sgs = append(sgs, sg)
	}
	return sgs, true, true
}

// ruleCoversListener reports whether an AWS ingress rule's protocol and port
// range include the listener's.
func ruleCoversListener(r ingressRule, l lbListener) bool {
	proto := strings.ToLower(r.Protocol)
	switch proto {
	case "", "-1":
		return true
	case "6":
		proto = "tcp"
	case "17":
		proto = "udp"
	}
	if !slices.Contains(listenerTransports(l.Protocol), proto) {
		return false
	}
	return r.FromPort <= l.Port && l.Port <= r.ToPort
}

// listenerTransports maps an ELBv2 listener protocol to the IP protocols its
// traffic arrives on.
func listenerTransports(p string) []string {
	switch strings.ToUpper(p) {
	case "UDP", "QUIC", "GENEVE":
		return []string{"udp"}
	case "TCP_UDP", "TCP_QUIC":
		return []string{"tcp", "udp"}
	}
	return []string{"tcp"} // HTTP, HTTPS, TCP, TLS
}

// listenerPortList renders listener ports, sorted and deduplicated.
func listenerPortList(ls []lbListener) string {
	ports := make([]int, 0, len(ls))
	for _, l := range ls {
		ports = append(ports, int(l.Port))
	}
	slices.Sort(ports)
	ports = slices.Compact(ports)
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ",")
}
