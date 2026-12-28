package correlate

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func rdsWithGroups(meta map[string]string) asset.Asset {
	m := map[string]string{"publicly_accessible": "true"}
	for k, v := range meta {
		m[k] = v
	}
	return asset.Asset{ID: "arn:aws:rds:eu-west-1:111111111111:db:example", Type: "rds_instance", Metadata: m}
}

// A publicly accessible RDS instance got an internet edge from the flag alone,
// so one whose only group admitted nothing but itself read as reachable.
func TestInternetReachability_RDSSecurityGroups(t *testing.T) {
	selfRef := sgWithIngress("sg-0db", `[{"protocol":"-1","sg_refs":["sg-0db"]}]`)
	for _, tc := range []struct {
		name     string
		assets   []asset.Asset
		wantVia  string
		demotion string
	}{
		{"a self-reference only demotes", []asset.Asset{selfRef, rdsWithGroups(map[string]string{"security_groups": "sg-0db"})},
			"", demotedECSGroupsClosed},
		{"private ranges only demote", []asset.Asset{
			sgWithIngress("sg-0db", `[{"protocol":"tcp","from_port":5432,"to_port":5432,"cidrs":["10.0.0.0/8"]}]`),
			rdsWithGroups(map[string]string{"security_groups": "sg-0db"})}, "", demotedECSGroupsClosed},
		{"no ingress rules at all demote", []asset.Asset{
			{ID: "sg-0db", Type: "security_group", Metadata: map[string]string{"ingress_rules": "0"}},
			rdsWithGroups(map[string]string{"security_groups": "sg-0db"})}, "", demotedECSGroupsClosed},
		{"world-open keeps the possible edge", []asset.Asset{
			sgWithIngress("sg-0db", `[{"protocol":"tcp","from_port":5432,"to_port":5432,"cidrs":["0.0.0.0/0"]}]`),
			rdsWithGroups(map[string]string{"security_groups": "sg-0db"})}, "rds_publicly_accessible", ""},
		{"IPv6 world-open keeps the possible edge", []asset.Asset{
			sgWithIngress("sg-0db", `[{"protocol":"tcp","from_port":5432,"to_port":5432,"cidrs":["::/0"]}]`),
			rdsWithGroups(map[string]string{"security_groups": "sg-0db"})}, "rds_publicly_accessible", ""},
		{"a public allowlist is possible", []asset.Asset{
			sgWithIngress("sg-0db", `[{"protocol":"tcp","from_port":5432,"to_port":5432,"cidrs":["203.0.113.7/32"]}]`),
			rdsWithGroups(map[string]string{"security_groups": "sg-0db"})}, "aws_sg_public_allowlist", ""},
		{"an unread prefix list is possible", []asset.Asset{
			sgWithIngress("sg-0db", `[{"protocol":"tcp","from_port":5432,"to_port":5432,"prefix_lists":["pl-0example"]}]`),
			rdsWithGroups(map[string]string{"security_groups": "sg-0db"})}, "aws_sg_prefix_list_unread", ""},
		{"one of two groups open is enough", []asset.Asset{selfRef,
			sgWithIngress("sg-0web", `[{"protocol":"-1","cidrs":["0.0.0.0/0"]}]`),
			rdsWithGroups(map[string]string{"security_groups": "sg-0db,sg-0web"})}, "rds_publicly_accessible", ""},
		{"an unread group keeps the flag-only edge", []asset.Asset{selfRef,
			rdsWithGroups(map[string]string{"security_groups": "sg-0db,sg-0unread"})}, "rds_publicly_accessible", ""},
		{"a group whose rules were not read keeps the flag-only edge", []asset.Asset{
			{ID: "sg-0db", Type: "security_group", Metadata: map[string]string{}},
			rdsWithGroups(map[string]string{"security_groups": "sg-0db"})}, "rds_publicly_accessible", ""},
		{"no groups recorded keeps the flag-only edge", []asset.Asset{rdsWithGroups(nil)}, "rds_publicly_accessible", ""},
		{"private subnets still demote before the groups", []asset.Asset{
			sgWithIngress("sg-0db", `[{"protocol":"-1","cidrs":["0.0.0.0/0"]}]`),
			rdsWithGroups(map[string]string{"security_groups": "sg-0db", "in_public_subnet": "false"})}, "", demotedPrivateSubnet},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := NewGraph(tc.assets)
			var edges []asset.Edge
			for e := range (InternetReachability{}).Edges(g) {
				if e.SrcType == "rds_instance" {
					edges = append(edges, e)
				}
			}
			demotions := InternetReachability{}.Demotions(g)
			if tc.demotion != "" {
				require.Empty(t, edges)
				require.Len(t, demotions, 1)
				require.Equal(t, tc.demotion, demotions[0].Reason)
				return
			}
			require.Len(t, edges, 1)
			require.Equal(t, asset.PublicAccessPossible, edges[0].Properties[asset.EdgePropPublicAccess],
				"a database asks for credentials: never confirmed")
			require.Equal(t, tc.wantVia, edges[0].Properties["via"])
			require.Empty(t, demotions)
		})
	}
}
