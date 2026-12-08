package oci

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/oracle/oci-go-sdk/v65/core"
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// ingressRule is one entry of the "ingress" metadata of a security list or
// network security group. Min and Max are the destination ports a TCP or
// all-protocol rule admits.
type ingressRule struct {
	Protocol   string `json:"protocol"`
	Source     string `json:"source"`
	SourceType string `json:"source_type"`
	Min        int    `json:"min"`
	Max        int    `json:"max"`
	Valid      bool   `json:"valid"`
}

func destinationPorts(protocol string, tcp *core.TcpOptions) (lo, hi int) {
	lo, hi = 1, 65535
	if protocol == "6" && tcp != nil && tcp.DestinationPortRange != nil && tcp.DestinationPortRange.Min != nil && tcp.DestinationPortRange.Max != nil {
		lo, hi = *tcp.DestinationPortRange.Min, *tcp.DestinationPortRange.Max
	}
	return lo, hi
}

func listIngress(rules []core.IngressSecurityRule) (string, error) {
	out := make([]ingressRule, 0, len(rules))
	for _, r := range rules {
		if r.Protocol == nil || r.Source == nil {
			return "", fmt.Errorf("incomplete security list ingress rule")
		}
		lo, hi := destinationPorts(*r.Protocol, r.TcpOptions)
		out = append(out, ingressRule{Protocol: *r.Protocol, Source: *r.Source, SourceType: string(r.SourceType), Min: lo, Max: hi, Valid: true})
	}
	raw, err := json.Marshal(out)
	return string(raw), err
}

func groupIngress(rules []core.SecurityRule) (string, error) {
	out := []ingressRule{}
	for _, r := range rules {
		if r.Direction != core.SecurityRuleDirectionIngress {
			continue
		}
		if r.Protocol == nil || r.Source == nil {
			return "", fmt.Errorf("incomplete NSG ingress rule")
		}
		lo, hi := destinationPorts(*r.Protocol, r.TcpOptions)
		out = append(out, ingressRule{Protocol: *r.Protocol, Source: *r.Source, SourceType: string(r.SourceType), Min: lo, Max: hi, Valid: r.IsValid == nil || *r.IsValid})
	}
	raw, err := json.Marshal(out)
	return string(raw), err
}

// defaultSecurityLists returns the OCIDs of the default security lists of the
// VCNs in the scope.
func defaultSecurityLists(ctx context.Context, cfg map[string]string, net core.VirtualNetworkClient) (map[string]bool, error) {
	compartment := cfg["compartment_id"]
	defaults := map[string]bool{}
	req := core.ListVcnsRequest{CompartmentId: &compartment}
	err := networkPages(func(page *string) (*string, error) {
		req.Page = page
		r, err := net.ListVcns(ctx, req)
		if err != nil {
			return nil, err
		}
		if r.Items == nil {
			return nil, fmt.Errorf("missing VCN list")
		}
		for _, v := range r.Items {
			if v.DefaultSecurityListId == nil || *v.DefaultSecurityListId == "" {
				return nil, fmt.Errorf("VCN without default security list")
			}
			defaults[*v.DefaultSecurityListId] = true
		}
		return r.OpcNextPage, nil
	})
	if err != nil {
		return nil, fmt.Errorf("list VCNs: %w", err)
	}
	return defaults, nil
}

func subnetPage(ctx context.Context, cfg map[string]string, net core.VirtualNetworkClient, page *string) ([]asset.Asset, *string, error) {
	compartment := cfg["compartment_id"]
	r, err := net.ListSubnets(ctx, core.ListSubnetsRequest{CompartmentId: &compartment, Page: page})
	if err != nil {
		return nil, nil, err
	}
	if r.Items == nil {
		return nil, nil, fmt.Errorf("missing subnets")
	}
	rows := make([]asset.Asset, 0, len(r.Items))
	for _, s := range r.Items {
		if !same(s.CompartmentId, compartment) || s.Id == nil || *s.Id == "" {
			return nil, nil, fmt.Errorf("invalid subnet identity")
		}
		if s.LifecycleState == core.SubnetLifecycleStateTerminating || s.LifecycleState == core.SubnetLifecycleStateTerminated {
			continue
		}
		rows = append(rows, regionalAsset(cfg, "oci_subnet", *s.Id, s.DisplayName, string(s.LifecycleState)))
	}
	return rows, r.OpcNextPage, nil
}

// securityListPage reads security lists. defaults is nil when the VCN read
// failed, which leaves is_default absent so the default-list check reads
// unknown.
func securityListPage(ctx context.Context, cfg map[string]string, net core.VirtualNetworkClient, defaults map[string]bool, page *string) ([]asset.Asset, *string, error) {
	compartment := cfg["compartment_id"]
	r, err := net.ListSecurityLists(ctx, core.ListSecurityListsRequest{CompartmentId: &compartment, Page: page})
	if err != nil {
		return nil, nil, err
	}
	if r.Items == nil {
		return nil, nil, fmt.Errorf("missing security lists")
	}
	rows := make([]asset.Asset, 0, len(r.Items))
	for _, s := range r.Items {
		if !same(s.CompartmentId, compartment) || s.Id == nil || *s.Id == "" || s.IngressSecurityRules == nil {
			return nil, nil, fmt.Errorf("invalid security list")
		}
		if s.LifecycleState == core.SecurityListLifecycleStateTerminating || s.LifecycleState == core.SecurityListLifecycleStateTerminated {
			continue
		}
		ingress, err := listIngress(s.IngressSecurityRules)
		if err != nil {
			return nil, nil, err
		}
		a := regionalAsset(cfg, "oci_security_list", *s.Id, s.DisplayName, string(s.LifecycleState))
		a.Metadata["ingress"] = ingress
		if defaults != nil {
			a.Metadata["is_default"] = strconv.FormatBool(defaults[*s.Id])
		}
		rows = append(rows, a)
	}
	return rows, r.OpcNextPage, nil
}

// groupPage reads network security groups and their ingress rules. A group
// whose rules cannot be read is dropped from the page error so the family
// reports partial instead of carrying an empty rule set.
func groupPage(ctx context.Context, cfg map[string]string, net core.VirtualNetworkClient, page *string) ([]asset.Asset, *string, error) {
	compartment := cfg["compartment_id"]
	r, err := net.ListNetworkSecurityGroups(ctx, core.ListNetworkSecurityGroupsRequest{CompartmentId: &compartment, Page: page})
	if err != nil {
		return nil, nil, err
	}
	if r.Items == nil {
		return nil, nil, fmt.Errorf("missing network security groups")
	}
	rows := make([]asset.Asset, 0, len(r.Items))
	for _, g := range r.Items {
		if !same(g.CompartmentId, compartment) || g.Id == nil || *g.Id == "" {
			return nil, nil, fmt.Errorf("invalid network security group")
		}
		if g.LifecycleState == core.NetworkSecurityGroupLifecycleStateTerminating || g.LifecycleState == core.NetworkSecurityGroupLifecycleStateTerminated {
			continue
		}
		var rules []core.SecurityRule
		req := core.ListNetworkSecurityGroupSecurityRulesRequest{NetworkSecurityGroupId: g.Id, Direction: core.ListNetworkSecurityGroupSecurityRulesDirectionIngress}
		err := networkPages(func(page *string) (*string, error) {
			req.Page = page
			res, err := net.ListNetworkSecurityGroupSecurityRules(ctx, req)
			if err != nil {
				return nil, err
			}
			if res.Items == nil {
				return nil, fmt.Errorf("missing NSG rule inventory")
			}
			rules = append(rules, res.Items...)
			return res.OpcNextPage, nil
		})
		if err != nil {
			return nil, nil, err
		}
		ingress, err := groupIngress(rules)
		if err != nil {
			return nil, nil, err
		}
		a := regionalAsset(cfg, "oci_network_security_group", *g.Id, g.DisplayName, string(g.LifecycleState))
		a.Metadata["ingress"] = ingress
		rows = append(rows, a)
	}
	return rows, r.OpcNextPage, nil
}
