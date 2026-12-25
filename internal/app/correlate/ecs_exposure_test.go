package correlate

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func publicECSService(meta map[string]string) asset.Asset {
	m := map[string]string{"public": "true", "public_access": asset.PublicAccessPossible, "assign_public_ip": "ENABLED"}
	for k, v := range meta {
		m[k] = v
	}
	return asset.Asset{ID: "arn:aws:ecs:eu-west-1:111111111111:service/prod/api", Type: "ecs_service", Metadata: m}
}

// An ECS service with a public task IP was graded possible from the address
// alone, whatever its security groups said, so a world-open service was never
// confirmed and a closed one never dropped.
func TestInternetReachability_ECSServiceSecurityGroups(t *testing.T) {
	world8080 := sgWithIngress("sg-0task", `[{"protocol":"tcp","from_port":8080,"to_port":8080,"cidrs":["0.0.0.0/0"]}]`)
	for _, tc := range []struct {
		name     string
		assets   []asset.Asset
		wantTier string
		wantVia  string
		demotion string
	}{
		{"world-open on a container port in a public subnet confirms", []asset.Asset{world8080, publicECSService(map[string]string{
			"security_groups": "sg-0task", "container_ports": "tcp:8080", "in_public_subnet": "true"})},
			asset.PublicAccessConfirmed, "aws_sg_world_open", ""},
		{"unread route stays possible", []asset.Asset{world8080, publicECSService(map[string]string{
			"security_groups": "sg-0task", "container_ports": "tcp:8080"})},
			asset.PublicAccessPossible, "aws_sg_world_open", ""},
		{"world-open on a port no container declares is possible", []asset.Asset{world8080, publicECSService(map[string]string{
			"security_groups": "sg-0task", "container_ports": "tcp:443", "in_public_subnet": "true"})},
			asset.PublicAccessPossible, "aws_sg_world_open", ""},
		{"no declared ports is possible, never closed", []asset.Asset{world8080, publicECSService(map[string]string{
			"security_groups": "sg-0task", "container_ports": "", "in_public_subnet": "true"})},
			asset.PublicAccessPossible, "aws_sg_world_open", ""},
		{"groups read and closed demote", []asset.Asset{
			sgWithIngress("sg-0task", `[{"protocol":"tcp","from_port":8080,"to_port":8080,"cidrs":["10.0.0.0/8"]}]`),
			publicECSService(map[string]string{"security_groups": "sg-0task", "container_ports": "tcp:8080"})},
			"", "", demotedECSGroupsClosed},
		{"private subnets demote", []asset.Asset{world8080, publicECSService(map[string]string{
			"security_groups": "sg-0task", "container_ports": "tcp:8080", "in_public_subnet": "false"})},
			"", "", demotedPrivateSubnet},
		{"unread group keeps the address-only tier", []asset.Asset{publicECSService(map[string]string{
			"security_groups": "sg-0unread", "container_ports": "tcp:8080"})},
			asset.PublicAccessPossible, "managed_public", ""},
		{"no groups recorded keeps the address-only tier", []asset.Asset{publicECSService(nil)},
			asset.PublicAccessPossible, "managed_public", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := NewGraph(tc.assets)
			var edges []asset.Edge
			for e := range (InternetReachability{}).Edges(g) {
				if e.SrcType == "ecs_service" {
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
			require.Equal(t, tc.wantTier, edges[0].Properties[asset.EdgePropPublicAccess])
			require.Equal(t, tc.wantVia, edges[0].Properties["via"])
			require.Empty(t, demotions)
		})
	}
}
