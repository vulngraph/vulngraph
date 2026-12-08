package oci

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/oracle/oci-go-sdk/v65/core"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// Evidence for a configured primary public IPv4 path. ZPR, host firewalls,
// stateless return traffic and appliance policies require separate evidence.
type ipv4Path struct {
	VNIC       string   `json:"vnic"`
	IP         string   `json:"ip"`
	Subnet     string   `json:"subnet"`
	RouteTable string   `json:"route_table"`
	Gateway    string   `json:"gateway"`
	RuleOwners []string `json:"rule_owners"`
}
type networkReads struct {
	client   core.VirtualNetworkClient
	subnets  map[string]core.Subnet
	routes   map[string]core.RouteTable
	gateways map[string]core.InternetGateway
	lists    map[string]core.SecurityList
	groups   map[string]bool
}

func observeNetwork(ctx context.Context, cfg map[string]string, vm core.ComputeClient, net core.VirtualNetworkClient, result *collect.Result) error {
	instances := map[string]bool{}
	for _, a := range result.Assets {
		if a.Type == "oci_instance" {
			instances[a.ID] = true
		}
	}
	if len(instances) == 0 {
		return nil
	}
	reads := networkReads{client: net, subnets: map[string]core.Subnet{}, routes: map[string]core.RouteTable{},
		gateways: map[string]core.InternetGateway{}, lists: map[string]core.SecurityList{}, groups: map[string]bool{}}
	paths := map[string][]ipv4Path{}
	attached := map[string]bool{}
	seen := map[string]bool{}
	compartment := cfg["compartment_id"]
	err := networkPages(func(page *string) (*string, error) {
		response, err := vm.ListVnicAttachments(ctx, core.ListVnicAttachmentsRequest{CompartmentId: &compartment, Page: page})
		if err != nil {
			return nil, err
		}
		if response.Items == nil {
			return nil, fmt.Errorf("missing VNIC attachment inventory")
		}
		for _, a := range response.Items {
			if !same(a.CompartmentId, compartment) {
				return nil, fmt.Errorf("VNIC attachment scope mismatch")
			}
			if a.LifecycleState == core.VnicAttachmentLifecycleStateDetached {
				continue
			}
			if a.LifecycleState != core.VnicAttachmentLifecycleStateAttached {
				return nil, fmt.Errorf("VNIC attachment in transition")
			}
			if a.InstanceId == nil || a.VnicId == nil || *a.VnicId == "" {
				return nil, fmt.Errorf("incomplete VNIC attachment")
			}
			if !instances[*a.InstanceId] {
				continue
			}
			if seen[*a.VnicId] {
				return nil, fmt.Errorf("duplicate attached VNIC")
			}
			seen[*a.VnicId] = true
			attached[*a.InstanceId] = true
			path, err := reads.ipv4Path(ctx, *a.VnicId)
			if err != nil {
				return nil, err
			}
			if path != nil {
				paths[*a.InstanceId] = append(paths[*a.InstanceId], *path)
			}
		}
		return response.OpcNextPage, nil
	})
	if err != nil {
		return err
	}
	for i := range result.Assets {
		a := &result.Assets[i]
		rows := paths[a.ID]
		if a.Type != "oci_instance" || !attached[a.ID] {
			continue
		}
		// This flag is confined to the modeled primary IPv4 path. It does
		// not assert that the instance is private on every address family.
		if len(rows) == 0 {
			a.Metadata["oci_primary_ipv4_path"] = "unmatched"
			continue
		}
		a.Metadata["oci_primary_ipv4_path"] = "matched"
		slices.SortFunc(rows, func(a, b ipv4Path) int { return strings.Compare(a.VNIC, b.VNIC) })
		raw, err := json.Marshal(rows)
		if err != nil {
			return err
		}
		a.Metadata["oci_public_ipv4_paths"] = string(raw)
		a.Metadata["public_access"] = asset.PublicAccessPossible
	}
	return nil
}
func networkPages(read func(*string) (*string, error)) error {
	var page *string
	seen := map[string]bool{}
	for {
		next, err := read(page)
		if err != nil {
			return err
		}
		if next == nil {
			return nil
		}
		if *next == "" || seen[*next] {
			return fmt.Errorf("invalid VCN pagination")
		}
		seen[*next] = true
		page = next
	}
}

func (r *networkReads) ipv4Path(ctx context.Context, id string) (*ipv4Path, error) {
	resp, err := r.client.GetVnic(ctx, core.GetVnicRequest{VnicId: &id})
	if err != nil {
		return nil, err
	}
	v := resp.Vnic
	if !same(v.Id, id) || v.LifecycleState != core.VnicLifecycleStateAvailable {
		return nil, fmt.Errorf("VNIC identity or state changed")
	}
	if v.PublicIp == nil || *v.PublicIp == "" {
		return nil, nil
	}
	ip, err := netip.ParseAddr(*v.PublicIp)
	if err != nil || !ip.Is4() || v.SubnetId == nil {
		return nil, fmt.Errorf("invalid VNIC public endpoint")
	}
	sub, ok := r.subnets[*v.SubnetId]
	if !ok {
		res, err := r.client.GetSubnet(ctx, core.GetSubnetRequest{SubnetId: v.SubnetId})
		if err != nil {
			return nil, err
		}
		sub = res.Subnet
		if !same(sub.Id, *v.SubnetId) || sub.VcnId == nil || sub.LifecycleState != core.SubnetLifecycleStateAvailable {
			return nil, fmt.Errorf("invalid subnet observation")
		}
		r.subnets[*sub.Id] = sub
	}
	if (sub.ProhibitInternetIngress != nil && *sub.ProhibitInternetIngress) || (sub.ProhibitPublicIpOnVnic != nil && *sub.ProhibitPublicIpOnVnic) {
		return nil, nil
	}
	if sub.SecurityListIds == nil || v.NsgIds == nil {
		return nil, fmt.Errorf("incomplete VNIC security memberships")
	}
	route := v.RouteTableId
	if route == nil {
		route = sub.RouteTableId
	}
	if route == nil {
		return nil, fmt.Errorf("missing VNIC routing table")
	}
	rt, ok := r.routes[*route]
	if !ok {
		res, err := r.client.GetRouteTable(ctx, core.GetRouteTableRequest{RtId: route})
		if err != nil {
			return nil, err
		}
		rt = res.RouteTable
		if !same(rt.Id, *route) || rt.LifecycleState != core.RouteTableLifecycleStateAvailable {
			return nil, fmt.Errorf("invalid route table")
		}
		r.routes[*route] = rt
	}
	if !same(rt.VcnId, *sub.VcnId) {
		return nil, fmt.Errorf("route table belongs to different VCN")
	}
	if rt.RouteRules == nil {
		return nil, fmt.Errorf("missing route rules")
	}
	for _, rule := range rt.RouteRules {
		dst := rule.Destination
		if dst == nil {
			dst = rule.CidrBlock
		}
		if dst == nil || *dst == "" {
			return nil, fmt.Errorf("missing route destination")
		}
		if !same(dst, "0.0.0.0/0") {
			continue
		}
		if rule.NetworkEntityId == nil || *rule.NetworkEntityId == "" {
			return nil, fmt.Errorf("missing default route target")
		}
		if !strings.HasPrefix(*rule.NetworkEntityId, "ocid1.internetgateway.") {
			continue
		}
		gid := *rule.NetworkEntityId
		ig, ok := r.gateways[gid]
		if !ok {
			res, err := r.client.GetInternetGateway(ctx, core.GetInternetGatewayRequest{IgId: &gid})
			if err != nil {
				return nil, err
			}
			ig = res.InternetGateway
			if !same(ig.Id, gid) {
				return nil, fmt.Errorf("gateway identity mismatch")
			}
			r.gateways[gid] = ig
		}
		if !same(ig.VcnId, *sub.VcnId) {
			return nil, fmt.Errorf("gateway belongs to different VCN")
		}
		if ig.IsEnabled == nil || ig.LifecycleState != core.InternetGatewayLifecycleStateAvailable {
			return nil, fmt.Errorf("incomplete internet gateway observation")
		}
		if !*ig.IsEnabled {
			continue
		}
		owners, err := r.ingressOwners(ctx, sub, v)
		if err != nil {
			return nil, err
		}
		if len(owners) > 0 {
			return &ipv4Path{id, ip.String(), *sub.Id, *route, gid, owners}, nil
		}
	}
	return nil, nil
}

func (r *networkReads) ingressOwners(ctx context.Context, sub core.Subnet, v core.Vnic) ([]string, error) {
	var owners []string
	for _, id := range sub.SecurityListIds {
		sl, ok := r.lists[id]
		if !ok {
			res, err := r.client.GetSecurityList(ctx, core.GetSecurityListRequest{SecurityListId: &id})
			if err != nil {
				return nil, err
			}
			sl = res.SecurityList
			if !same(sl.Id, id) || sl.LifecycleState != core.SecurityListLifecycleStateAvailable {
				return nil, fmt.Errorf("invalid security list")
			}
			r.lists[id] = sl
		}
		if !same(sl.VcnId, *sub.VcnId) {
			return nil, fmt.Errorf("security list belongs to different VCN")
		}
		if sl.IngressSecurityRules == nil {
			return nil, fmt.Errorf("missing security list rules")
		}
		for _, rule := range sl.IngressSecurityRules {
			if rule.Source == nil || rule.Protocol == nil {
				return nil, fmt.Errorf("incomplete security list ingress rule")
			}
			if (rule.SourceType == "" || rule.SourceType == core.IngressSecurityRuleSourceTypeCidrBlock) && same(rule.Source, "0.0.0.0/0") && rule.Protocol != nil && *rule.Protocol != "" {
				owners = append(owners, id)
				break
			}
		}
	}
	for _, id := range v.NsgIds {
		allowed, ok := r.groups[id]
		if !ok {
			err := networkPages(func(page *string) (*string, error) {
				res, err := r.client.ListNetworkSecurityGroupSecurityRules(ctx, core.ListNetworkSecurityGroupSecurityRulesRequest{NetworkSecurityGroupId: &id, Page: page})
				if err != nil {
					return nil, err
				}
				if res.Items == nil {
					return nil, fmt.Errorf("missing NSG rule inventory")
				}
				for _, rule := range res.Items {
					if rule.Direction == core.SecurityRuleDirectionEgress {
						continue
					}
					if rule.Direction != core.SecurityRuleDirectionIngress || rule.Source == nil || *rule.Source == "" || rule.Protocol == nil || *rule.Protocol == "" {
						return nil, fmt.Errorf("incomplete NSG ingress rule")
					}
					switch rule.SourceType {
					case core.SecurityRuleSourceTypeServiceCidrBlock, core.SecurityRuleSourceTypeNetworkSecurityGroup:
						continue
					case core.SecurityRuleSourceTypeCidrBlock:
						if (rule.IsValid == nil || *rule.IsValid) && same(rule.Source, "0.0.0.0/0") {
							allowed = true
						}
					default:
						return nil, fmt.Errorf("unrecognized NSG ingress source type %q", rule.SourceType)
					}
				}
				return res.OpcNextPage, nil
			})
			if err != nil {
				return nil, err
			}
			r.groups[id] = allowed
		}
		if allowed {
			owners = append(owners, id)
		}
	}
	slices.Sort(owners)
	return slices.Compact(owners), nil
}
