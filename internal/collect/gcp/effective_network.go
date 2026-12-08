package gcp

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
	compute "google.golang.org/api/compute/v1"
)

type effectiveNetworkKey struct{ owner, region, network string }

func addInstanceNetworks(res *collect.Result, seen map[string]bool, project, id string, in gceInstance, now time.Time) {
	nics := in.NetworkInterfaces
	if nics == nil {
		nics = []gceNetworkInterface{{NetworkProject: project, Network: in.Network}}
	}
	linked := map[string]bool{}
	for _, n := range nics {
		if n.NetworkProject == "" || n.Network == "" {
			continue
		}
		netID := vpcNetworkID(n.NetworkProject, n.Network)
		if linked[netID] {
			continue
		}
		linked[netID] = true
		// A service project may reference a host VPC. Only its owner inventories
		// the VPC itself; a service-project reread must not replace the host's data.
		if n.NetworkProject == project && !seen[netID] {
			seen[netID] = true
			res.Assets = append(res.Assets, asset.Asset{ID: netID, Name: n.Network, Type: "vpc_network", Provider: asset.ProviderGCP, AccountID: project, DiscoveredAt: now, LastSeen: now})
		}
		res.Edges = append(res.Edges, asset.Edge{SrcID: id, SrcType: "gce_instance", DstID: netID, DstType: "vpc_network", EdgeType: "runs_in"})
	}
}

// One provider read per distinct public network/region, including host-owned
// networks. The NIC references the exact rule revision used by this observation.
func observeEffectiveNetworks(ctx context.Context, svc *compute.Service, project string, in *gceInstance, now time.Time, cache map[effectiveNetworkKey]string, res *collect.Result) {
	if ctx.Err() != nil {
		res.Partial = true
		return
	}
	region := ""
	zone := lastSegment(in.Zone)
	pos := strings.LastIndexByte(zone, '-')
	if pos > 0 {
		region = zone[:pos]
	}
	for i := range in.NetworkInterfaces {
		n := &in.NetworkInterfaces[i]
		if n.PublicIPv4 == "" && len(n.ExternalIPv6) == 0 && !n.Unknown {
			continue
		}
		n.EffectiveScope = "unknown"
		key := effectiveNetworkKey{n.NetworkProject, region, n.Network}
		if svc == nil || key.owner == "" || region == "" || key.network == "" {
			continue
		}
		if ref, ok := cache[key]; ok {
			n.EffectiveScope = ref
			continue
		}
		cache[key] = "unknown"
		revision, rows, err := readEffectiveRules(ctx, svc, key)
		if err != nil {
			res.Partial = true
			log.FromContext(ctx).Warn().Err(err).Str("network", key.network).Str("network_project", key.owner).Str("region", region).Msg("GCP effective firewall observation incomplete")
			continue
		}
		if rows == nil {
			continue
		}
		id := project + "/effective-firewalls/" + key.owner + "/" + region + "/" + key.network
		// Keep the asset ID stable and refuse mixed-version VM and rules reads.
		n.EffectiveScope = id + "#" + revision
		cache[key] = n.EffectiveScope
		res.Assets = append(res.Assets, asset.Asset{ID: id, Type: "gcp_effective_firewalls", Name: key.network, Region: region, AccountID: project, Provider: asset.ProviderGCP, LastSeen: now, DiscoveredAt: now, Metadata: map[string]string{"network": key.network, "network_owner": key.owner, "effective_rules": string(rows), "effective_revision": revision}})
	}
}

func readEffectiveRules(ctx context.Context, svc *compute.Service, k effectiveNetworkKey) (string, []byte, error) {
	networkRef := "https://www.googleapis.com/compute/v1/projects/" + k.owner + "/global/networks/" + k.network
	r, err := svc.RegionNetworkFirewallPolicies.GetEffectiveFirewalls(k.owner, k.region, networkRef).Context(ctx).Do()
	if err != nil {
		return "", nil, err
	}
	order := "AFTER_CLASSIC_FIREWALL"
	for _, p := range r.FirewallPolicys {
		if p != nil && (p.Type == "NETWORK" || p.Type == "NETWORK_REGIONAL") {
			net, err := svc.Networks.Get(k.owner, k.network).Fields("networkFirewallPolicyEnforcementOrder").Context(ctx).Do()
			if err != nil {
				return "", nil, err
			}
			if net.NetworkFirewallPolicyEnforcementOrder != "" {
				order = net.NetworkFirewallPolicyEnforcementOrder
			}
			break
		}
	}
	return effectiveRules(r, k, order)
}

const layerPriority int64 = 1 << 32

func effectiveRules(response *compute.RegionNetworkFirewallPoliciesGetEffectiveFirewallsResponse, k effectiveNetworkKey, order string) (string, []byte, error) {
	// Unknown scope and unsupported matchers must never authorize withdrawal.
	if order != "BEFORE_CLASSIC_FIREWALL" && order != "AFTER_CLASSIC_FIREWALL" {
		return "", nil, nil
	}
	layers := map[string]int64{"HIERARCHY": 0, "classic": 1, "NETWORK": 2, "NETWORK_REGIONAL": 3}
	if order == "BEFORE_CLASSIC_FIREWALL" {
		layers["classic"], layers["NETWORK"], layers["NETWORK_REGIONAL"] = 3, 1, 2
	}
	rows := []map[string]string{}
	retained := 0
	appendRule := func(f gcpFirewall, id string, layer int64) bool {
		row := map[string]string{
			"id": id, "network": k.network, "priority": strconv.FormatInt(layer*layerPriority+f.Priority, 10),
			"source_ranges": strings.Join(f.SourceRanges, ","), "destination_ranges": strings.Join(f.DestinationRanges, ","),
			"target_tags": strings.Join(f.TargetTags, ","), "target_sas": strings.Join(f.TargetSAs, ","),
			"allowed": f.Allowed, "denied": f.Denied,
		}
		for key, val := range row {
			retained += len(key) + len(val) + 8
		}
		if retained > 64<<10 {
			return false
		}
		rows = append(rows, row)
		return true
	}
	for _, raw := range response.Firewalls {
		if raw == nil || raw.Network == "" || networkOwner(raw.Network) != k.owner || lastSegment(raw.Network) != k.network {
			return "", nil, nil
		}
		if raw.Disabled || raw.Direction == "EGRESS" {
			continue
		}
		if raw.Name == "" || raw.Direction != "INGRESS" || raw.Priority < 0 || raw.Priority > 65535 {
			return "", nil, nil
		}
		// A classic rule has exactly one action. Ignoring a missing action
		// would let the implied deny withdraw earlier exposure evidence.
		hasAllow, hasDeny := len(raw.Allowed) > 0, len(raw.Denied) > 0
		if hasAllow == hasDeny {
			return "", nil, nil
		}
		for _, v := range raw.Allowed {
			if v == nil || v.IPProtocol == "" {
				return "", nil, nil
			}
		}
		for _, v := range raw.Denied {
			if v == nil || v.IPProtocol == "" {
				return "", nil, nil
			}
		}
		f := toNeutralFirewall(raw)
		if !appendRule(f, k.owner+"/firewall/"+raw.Name, layers["classic"]) {
			return "", nil, nil
		}
	}
	seen := map[string]bool{}
	for _, p := range response.FirewallPolicys {
		if p == nil {
			return "", nil, nil
		}
		active := false
		for _, r := range p.Rules {
			if r == nil {
				return "", nil, nil
			}
			if r.Disabled || r.Direction == "EGRESS" {
				continue
			}
			if r.Action == "goto_next" && r.Priority == 2147483647 {
				continue
			}
			if seen[p.Type] || p.Name == "" {
				return "", nil, nil
			}
			layer, ok := layers[p.Type]
			if !ok || p.Type == "classic" {
				return "", nil, nil
			}
			f, ok := effectivePolicyRule(r, k.network)
			if !ok {
				return "", nil, nil
			}
			if !appendRule(f, p.Name+"/rule/"+strconv.FormatInt(r.Priority, 10), layer) {
				return "", nil, nil
			}
			active = true
		}
		if active {
			seen[p.Type] = true
		}
	}
	slices.SortFunc(rows, func(a, b map[string]string) int { return strings.Compare(a["id"], b["id"]) })
	data, err := json.Marshal(rows)
	if err != nil {
		return "", nil, err
	}
	if len(data) > 64<<10 {
		return "", nil, nil
	}
	return fmt.Sprintf("%x", sha256.Sum256(data)), data, nil
}

func effectivePolicyRule(r *compute.FirewallPolicyRule, network string) (gcpFirewall, bool) {
	f := gcpFirewall{Network: network, Priority: r.Priority, TargetSAs: r.TargetServiceAccounts}
	if r.Direction != "INGRESS" || (r.Action != "allow" && r.Action != "deny") || r.Priority < 0 || r.Priority > 2147483647 || r.Match == nil || len(r.TargetResources)+len(r.TargetSecureTags)+len(r.TargetForwardingRules) > 0 || (r.TargetType != "" && r.TargetType != "INSTANCES") {
		return f, false
	}
	m := *r.Match
	f.SourceRanges, f.DestinationRanges = m.SrcIpRanges, m.DestIpRanges
	if len(f.SourceRanges) == 0 {
		return f, false
	}
	for _, rangeSet := range [][]string{f.SourceRanges, f.DestinationRanges} {
		for _, cidr := range rangeSet {
			if _, err := netip.ParsePrefix(cidr); err != nil {
				return f, false
			}
		}
	}
	var ports []string
	for _, l := range m.Layer4Configs {
		if l == nil || l.IpProtocol == "" {
			return f, false
		}
		ports = append(ports, protoPorts(l.IpProtocol, l.Ports))
	}
	if len(ports) == 0 {
		return f, false
	}
	m.SrcIpRanges, m.DestIpRanges, m.Layer4Configs = nil, nil, nil
	// Any other selector (including a future SDK field) makes the decision unresolved.
	rest, err := json.Marshal(&m)
	if err != nil || string(rest) != "{}" {
		return f, false
	}
	if r.Action == "allow" {
		f.Allowed = strings.Join(ports, ";")
	} else {
		f.Denied = strings.Join(ports, ";")
	}
	return f, true
}
