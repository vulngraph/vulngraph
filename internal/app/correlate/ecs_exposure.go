package correlate

import (
	"slices"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/internal/cidrset"
)

// demotedECSGroupsClosed is the Demotion reason for an ECS service whose tasks
// get a public IP but whose every security group was read and admits nothing
// from the internet.
const demotedECSGroupsClosed = "aws_sg_closed"

// ecsServiceExposure grades an ECS service whose awsvpc tasks get a public IP
// (assign_public_ip ENABLED) against the security groups on those tasks, the
// way ec2Exposure grades an instance. handled is false when the groups are not
// known (not awsvpc, none listed, or a group not read): the caller keeps the
// address-only possible tier, never a clean verdict.
//
//   - confirmed: a group admits 0.0.0.0/0 on a port a container declares, on
//     a subnet observed to route to an internet gateway;
//   - possible: the route was not read, the open port is not one a container
//     declares (in awsvpc mode a process can listen on any port), or the port
//     is admitted from a managed prefix list whose entries are not read;
//   - demoted: every subnet is observed private, or every group was read and
//     none admits the internet or a prefix list.
func ecsServiceExposure(g Graph, svc asset.Asset) (edge asset.Edge, demotion string, handled bool) {
	ids := splitValues(svc.Metadata["security_groups"])
	if len(ids) == 0 {
		return asset.Edge{}, "", false
	}
	sgs := make([]asset.Asset, 0, len(ids))
	for _, id := range ids {
		sg, ok := g.SecurityGroup(id)
		if !ok || !sgIngressObserved(sg) {
			return asset.Edge{}, "", false
		}
		sgs = append(sgs, sg)
	}
	basis, private := routeBasis(svc, false)
	if private {
		return asset.Edge{}, demotedPrivateSubnet, true
	}
	ports, portsKnown := containerPortSet(svc.Metadata)
	var declared, other []string
	var prefixed bool
	for _, sg := range sgs {
		for _, r := range parseIngress(sg.Metadata["ingress"]) {
			if !checks.PortAddressed(r.Protocol) {
				continue
			}
			switch {
			case cidrset.Cover(cidrset.Parse(r.CIDRs), cidrset.WorldV4):
				if portsKnown && slices.ContainsFunc(ports, func(p containerPort) bool { return ruleCoversPort(r, p) }) {
					declared = append(declared, portLabel(r))
				} else {
					other = append(other, portLabel(r))
				}
			case len(r.PrefixLists) > 0:
				prefixed = true
			}
		}
	}
	props := map[string]string{"security_group": strings.Join(ids, ","), "exposure_basis": basis, "address_family": "ipv4"}
	switch {
	case len(declared) > 0:
		tier := asset.PublicAccessConfirmed
		if basis == basisRouteUnknown {
			tier = asset.PublicAccessPossible
		}
		props["ports"] = mergedPortLabel(declared)
		return exposureEdge(svc, "aws_sg_world_open", tier, props), "", true
	case len(other) > 0:
		props["ports"] = mergedPortLabel(other)
		return exposureEdge(svc, "aws_sg_world_open", asset.PublicAccessPossible, props), "", true
	case prefixed:
		return exposureEdge(svc, "aws_sg_prefix_list_unread", asset.PublicAccessPossible, props), "", true
	}
	return asset.Edge{}, demotedECSGroupsClosed, true
}

// containerPort is one declared container port mapping.
type containerPort struct {
	proto string
	port  int32
}

// containerPortSet parses container_ports ("tcp:8080,udp:53"). known is false
// when the key is absent or lists nothing: no mapping is not "nothing listens".
func containerPortSet(meta map[string]string) (ports []containerPort, known bool) {
	for _, v := range splitValues(meta["container_ports"]) {
		proto, num, ok := strings.Cut(v, ":")
		n, err := strconv.ParseInt(num, 10, 32)
		if !ok || err != nil {
			return nil, false
		}
		ports = append(ports, containerPort{proto: strings.ToLower(proto), port: int32(n)})
	}
	return ports, len(ports) > 0
}

// ruleCoversPort reports whether an AWS ingress rule's protocol and range
// include the port.
func ruleCoversPort(r ingressRule, p containerPort) bool {
	switch strings.ToLower(r.Protocol) {
	case "", "-1":
		return true
	case "tcp", "6":
		if p.proto != "tcp" {
			return false
		}
	case "udp", "17":
		if p.proto != "udp" {
			return false
		}
	default:
		return false
	}
	return r.FromPort <= p.port && p.port <= r.ToPort
}
