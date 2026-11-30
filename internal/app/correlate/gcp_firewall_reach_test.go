package correlate

import (
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func gceInstance(id, network, tags string) asset.Asset {
	return asset.Asset{
		ID: id, Name: id, Type: "gce_instance", AccountID: "proj", Provider: asset.ProviderGCP,
		Metadata: map[string]string{"network": network, "network_tags": tags},
	}
}

func gcpFirewallRule(id, network, sourceTags, targetTags string) asset.Asset {
	return asset.Asset{
		ID: id, Name: id, Type: "gcp_firewall", AccountID: "proj", Provider: asset.ProviderGCP,
		Metadata: map[string]string{
			"network": network, "direction": "INGRESS", "disabled": "false",
			"source_tags": sourceTags, "target_tags": targetTags, "allowed": "tcp:22",
		},
	}
}

func TestGCPFirewallReachability_TagBasedIntraVPC(t *testing.T) {
	g := NewGraph([]asset.Asset{
		gcpFirewallRule("fw-ssh", "vpc1", "bastion", "app"),
		gceInstance("bastion-1", "vpc1", "bastion"),
		gceInstance("app-1", "vpc1", "app"),
	})

	edges := GCPFirewallReachability{}.Correlate(g)
	require.Len(t, edges, 1, "governed app instance permits ingress from the bastion")
	e := edges[0]
	require.Equal(t, EdgeSGAllowsFrom, e.EdgeType)
	require.Equal(t, "app-1", e.SrcID, "governed instance is the source of the sg_allows_from edge")
	require.Equal(t, "bastion-1", e.DstID, "source-tagged instance is what it allows ingress from")
	require.Equal(t, "gcp_firewall_reachability", e.Properties["rule"])
	require.Equal(t, "tcp:22", e.Properties["ports"])
}

func TestGCPFirewallReachability_WholeNetworkTargetGoverned(t *testing.T) {
	// No target tags → the rule governs the whole network; every same-network
	// instance is a governed endpoint.
	g := NewGraph([]asset.Asset{
		gcpFirewallRule("fw", "vpc1", "bastion", ""),
		gceInstance("bastion-1", "vpc1", "bastion"),
		gceInstance("app-1", "vpc1", "app"),
	})
	edges := GCPFirewallReachability{}.Correlate(g)
	// Governed = all in vpc1 (bastion-1, app-1); source = bastion-1.
	// bastion-1 -> bastion-1 self is skipped; so app-1 -> bastion-1.
	require.Len(t, edges, 1)
	require.Equal(t, "app-1", edges[0].SrcID)
	require.Equal(t, "bastion-1", edges[0].DstID)
}

func TestGCPFirewallReachability_NoSourceTagsSkipped(t *testing.T) {
	// A world-open or CIDR-only rule (no source tags) is not lateral movement.
	g := NewGraph([]asset.Asset{
		gcpFirewallRule("fw", "vpc1", "", "app"),
		gceInstance("app-1", "vpc1", "app"),
	})
	require.Empty(t, GCPFirewallReachability{}.Correlate(g))
}

func TestGCPFirewallReachability_CrossNetworkExcluded(t *testing.T) {
	g := NewGraph([]asset.Asset{
		gcpFirewallRule("fw", "vpc1", "bastion", "app"),
		gceInstance("bastion-1", "vpc2", "bastion"), // different network
		gceInstance("app-1", "vpc1", "app"),
	})
	require.Empty(t, GCPFirewallReachability{}.Correlate(g), "no source instance in the rule's network")
}

func TestGCPFirewallReachability_DisabledSkipped(t *testing.T) {
	fw := gcpFirewallRule("fw", "vpc1", "bastion", "app")
	fw.Metadata["disabled"] = "true"
	g := NewGraph([]asset.Asset{
		fw,
		gceInstance("bastion-1", "vpc1", "bastion"),
		gceInstance("app-1", "vpc1", "app"),
	})
	require.Empty(t, GCPFirewallReachability{}.Correlate(g))
}

func TestGCPFirewallReachability_EgressSkipped(t *testing.T) {
	fw := gcpFirewallRule("fw", "vpc1", "bastion", "app")
	fw.Metadata["direction"] = "EGRESS"
	g := NewGraph([]asset.Asset{
		fw,
		gceInstance("bastion-1", "vpc1", "bastion"),
		gceInstance("app-1", "vpc1", "app"),
	})
	require.Empty(t, GCPFirewallReachability{}.Correlate(g))
}

func TestAzureNSGFoldedIntoSharedSG(t *testing.T) {
	// Azure VMs carry their NSGs in nsg_ids; folding that key into the SG index
	// gives them the same connected_via_sg lateral adjacency as AWS.
	nsg := asset.Asset{ID: "nsg-1", Type: "security_group", Provider: asset.ProviderAzure}
	vm1 := asset.Asset{ID: "vm-a", Type: "azure_vm", Provider: asset.ProviderAzure,
		Metadata: map[string]string{"nsg_ids": "nsg-1"}}
	vm2 := asset.Asset{ID: "vm-b", Type: "azure_vm", Provider: asset.ProviderAzure,
		Metadata: map[string]string{"nsg_ids": "nsg-1"}}

	g := NewGraph([]asset.Asset{nsg, vm1, vm2})
	require.Contains(t, g.AssetsBySG(), "nsg-1")
	require.Len(t, g.AssetsBySG()["nsg-1"], 2, "both VMs indexed under the shared NSG")

	edges := SharedSecurityGroup{}.Correlate(g)
	require.NotEmpty(t, edges, "VMs sharing an NSG are connected_via_sg")
	for _, e := range edges {
		require.Equal(t, EdgeConnectedViaSG, e.EdgeType)
		require.Equal(t, "nsg-1", e.DstID)
	}
}

func TestGCPFirewallReachability_DenyRuleEmitsNoAllowEdge(t *testing.T) {
	instances := []asset.Asset{gceInstance("web-1", "vpc1", "web"), gceInstance("app-1", "vpc1", "app")}
	tests := []struct {
		name  string
		meta  map[string]string
		edges int
	}{
		{"allow", map[string]string{"allowed": "tcp:22"}, 1},
		{"deny", map[string]string{"allowed": "", "denied": "tcp:22"}, 0},
		{"legacy deny flag", map[string]string{"allowed": "", "deny_world": "true"}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fw := gcpFirewallRule("fw", "vpc1", "web", "app")
			for k, v := range tt.meta {
				fw.Metadata[k] = v
			}
			edges := GCPFirewallReachability{}.Correlate(NewGraph(append([]asset.Asset{fw}, instances...)))
			require.Len(t, edges, tt.edges)
		})
	}
}

// The view has no ORDER BY, so the cap must pick the same edges whatever
// order the instances arrive in.
func TestGCPFirewallReachability_CapIsOrderIndependent(t *testing.T) {
	assets := []asset.Asset{gcpFirewallRule("fw", "vpc1", "web", "")}
	for i := range 60 {
		assets = append(assets, gceInstance(fmt.Sprintf("web-%02d", i), "vpc1", "web"))
	}
	reversed := slices.Clone(assets)
	slices.Reverse(reversed)

	edgeSet := func(in []asset.Asset) []string {
		var out []string
		for _, e := range (GCPFirewallReachability{}).Correlate(NewGraph(in)) {
			out = append(out, e.SrcID+">"+e.DstID)
		}
		return out
	}
	forward := edgeSet(assets)
	require.Len(t, forward, maxFirewallReachEdgesPerRule, "60 instances offer 3540 pairs, more than the cap")
	require.ElementsMatch(t, forward, edgeSet(reversed))
}

// A rule may name its sources by service account instead of by tag. The
// instances running as that account are the sources, under the same project
// and network guards as source tags and within the same per-rule cap.
func TestGCPFirewallReachability_SourceServiceAccounts(t *testing.T) {
	const batchSA = "batch@proj.iam.gserviceaccount.com"
	runsAs := func(a asset.Asset, sa string) asset.Asset {
		a.Metadata["exec_role"] = "serviceAccount:" + sa
		return a
	}
	saRule := func() asset.Asset {
		fw := gcpFirewallRule("fw", "vpc1", "", "app")
		fw.Metadata["source_sas"] = batchSA
		return fw
	}
	app := gceInstance("app-1", "vpc1", "app")
	otherProject := runsAs(gceInstance("batch-x", "vpc1", ""), batchSA)
	otherProject.AccountID = "other-proj"

	tests := []struct {
		name   string
		fw     asset.Asset
		source asset.Asset
		want   []string
	}{
		{"instance running as the source account", saRule(), runsAs(gceInstance("batch-1", "vpc1", ""), batchSA), []string{"app-1>batch-1"}},
		{"instance running as another account", saRule(), runsAs(gceInstance("batch-1", "vpc1", ""), "web@proj.iam.gserviceaccount.com"), nil},
		{"instance with no service account", saRule(), gceInstance("batch-1", "vpc1", ""), nil},
		{"source account on another network", saRule(), runsAs(gceInstance("batch-1", "vpc2", ""), batchSA), nil},
		{"source account in another project", saRule(), otherProject, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, e := range (GCPFirewallReachability{}).Correlate(NewGraph([]asset.Asset{tt.fw, app, tt.source})) {
				require.Equal(t, EdgeSGAllowsFrom, e.EdgeType)
				got = append(got, e.SrcID+">"+e.DstID)
			}
			require.ElementsMatch(t, tt.want, got)
		})
	}

	t.Run("shares the per-rule cap", func(t *testing.T) {
		fw := saRule()
		fw.Metadata["target_tags"] = ""
		assets := []asset.Asset{fw}
		for i := range 60 {
			assets = append(assets, runsAs(gceInstance(fmt.Sprintf("batch-%02d", i), "vpc1", ""), batchSA))
		}
		require.Len(t, GCPFirewallReachability{}.Correlate(NewGraph(assets)), maxFirewallReachEdgesPerRule)
	})
}
