package correlate

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// A rule admitting another instance's public IP as a /32 is a lateral grant
// from that instance. Only sg_refs were modelled, so the instance behind the
// rule read measured unreachable from the instance it names.
func TestSecurityGroupAllows_HostCIDRNamingAnInstancePublicIP(t *testing.T) {
	target := asset.Asset{ID: "sg-0target", Type: "security_group", Metadata: map[string]string{
		"ingress": `[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["198.51.100.7/32"]},
			{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["198.51.100.7/32","203.0.113.0/24"]},
			{"protocol":"tcp","from_port":5432,"to_port":5432,"cidrs":["192.0.2.9/32"]}]`,
	}}
	source := asset.Asset{ID: "i-0source", Type: "ec2_instance", PublicIP: "198.51.100.7",
		Metadata: map[string]string{"security_groups": "sg-0other"}}
	eip := asset.Asset{ID: "eipalloc-0example", Type: "elastic_ip", PublicIP: "198.51.100.7"}

	var got []asset.Edge
	for e := range (SecurityGroupAllows{}).Edges(NewGraph([]asset.Asset{target, source, eip})) {
		got = append(got, e)
	}
	require.Len(t, got, 1, "one edge to the instance holding the address; the EIP and the unmatched /32 add none")
	e := got[0]
	require.Equal(t, EdgeSGAllowsFrom, e.EdgeType)
	require.Equal(t, "sg-0target", e.SrcID)
	require.Equal(t, "i-0source", e.DstID, "the grant is to that host, not to every member of its groups")
	require.Equal(t, "ec2_instance", e.DstType)
	require.Equal(t, "tcp:22,tcp:443", e.Properties["ports"])
	require.Equal(t, "public_ip", e.Properties["source"])
}

// A staged sweep reads only the instances a host rule names. Loading every
// instance as the rule's complete context refused it on a fleet larger than the
// context budget (100k instances: 37 MB against 16 MiB).
func TestStagedSecurityGroupAllows_LoadsOnlyNamedHosts(t *testing.T) {
	rows := []asset.Asset{{ID: "sg-0target", Type: "security_group", Metadata: map[string]string{
		"ingress": `[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["198.51.100.7/32"],"sg_refs":["sg-0peer"]}]`,
	}}, {ID: "sg-0peer", Type: "security_group"}}
	for i := range 400 {
		rows = append(rows, asset.Asset{ID: fmt.Sprintf("i-%04d", i), Type: "ec2_instance", PublicIP: fmt.Sprintf("203.0.113.%d", i%250),
			Metadata: map[string]string{"payload": strings.Repeat("x", 512)}})
	}
	rows = append(rows, asset.Asset{ID: "i-0source", Type: "ec2_instance", PublicIP: "198.51.100.7"})

	full := &fakeWriter{}
	_, err := NewService(&fakeLoader{assets: rows}, full, []Rule{SecurityGroupAllows{}}).Correlate(context.Background())
	require.NoError(t, err)

	limits := DefaultStagedViewLimits()
	limits.PageRows, limits.ContextBytes = 50, 64<<10 // every instance together is over 200 KiB
	staged := &fakeWriter{}
	_, err = NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}, staged, []Rule{SecurityGroupAllows{}}).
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
	require.ElementsMatch(t, []string{"sg-0target|sg_allows_from|sg-0peer", "sg-0target|sg_allows_from|i-0source"}, keys(staged.got))
}

// A wider CIDR that merely contains the address is not a grant naming it.
func TestSecurityGroupAllows_WideCIDRIsNotAHostGrant(t *testing.T) {
	target := asset.Asset{ID: "sg-0target", Type: "security_group", Metadata: map[string]string{
		"ingress": `[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["198.51.100.0/24"]}]`,
	}}
	source := asset.Asset{ID: "i-0source", Type: "ec2_instance", PublicIP: "198.51.100.7"}
	for range (SecurityGroupAllows{}).Edges(NewGraph([]asset.Asset{target, source})) {
		t.Fatal("no edge expected")
	}
}
