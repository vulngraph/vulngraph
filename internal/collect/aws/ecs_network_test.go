package aws

import (
	"context"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// An awsvpc service's security groups were dropped (only AssignPublicIp was
// read), so the service had no connected_via_sg edge and the datastores its
// groups admit read "measured unreachable".
func TestCollectECS_AwsvpcSecurityGroupsAndSubnets(t *testing.T) {
	f := ecsTestFake()
	f.services[0].NetworkConfiguration.AwsvpcConfiguration.SecurityGroups = []string{"sg-0example1", "sg-0example2"}
	f.services[0].NetworkConfiguration.AwsvpcConfiguration.Subnets = []string{"subnet-0a", "subnet-0b"}
	bridge := ecstypes.Service{
		ServiceArn:     awssdk.String("arn:aws:ecs:eu-west-1:1:service/prod/legacy"),
		ServiceName:    awssdk.String("legacy"),
		LaunchType:     ecstypes.LaunchTypeEc2,
		TaskDefinition: awssdk.String("arn:aws:ecs:eu-west-1:1:task-definition/web:3"),
	}
	f.services = append(f.services, bridge)

	assets, _, _, err := collectECSResources(context.Background(), f, "eu-west-1", "1", time.Now())
	require.NoError(t, err)
	services := byTypeOf(assets)["ecs_service"]
	require.Len(t, services, 2)
	require.Equal(t, "sg-0example1,sg-0example2", services[0].Metadata["security_groups"])
	require.Equal(t, "subnet-0a,subnet-0b", services[0].Metadata["subnet_ids"])
	require.NotContains(t, services[1].Metadata, "security_groups",
		"a bridge/host task uses the host's interfaces: its groups are unknown here, not none")
}

// The container ports a service's security groups are graded against, and its
// subnets' routing, so a public task IP is graded like an instance's.
func TestCollectECS_ContainerPortsAndSubnetRouting(t *testing.T) {
	require.Equal(t, "tcp:443,tcp:8080,udp:53", containerPorts([]ecstypes.ContainerDefinition{
		{PortMappings: []ecstypes.PortMapping{{ContainerPort: awssdk.Int32(8080)}, {ContainerPort: awssdk.Int32(443), Protocol: ecstypes.TransportProtocolTcp}}},
		{PortMappings: []ecstypes.PortMapping{{ContainerPort: awssdk.Int32(53), Protocol: ecstypes.TransportProtocolUdp}, {ContainerPort: awssdk.Int32(8080)}}},
	}))

	assets := []asset.Asset{
		{ID: "subnet-pub", Type: "subnet", Provider: asset.ProviderAWS, Region: "r", Metadata: map[string]string{"vpc_id": "vpc-1"}},
		{ID: "svc", Type: "ecs_service", Provider: asset.ProviderAWS, Region: "r", Metadata: map[string]string{"subnet_ids": "subnet-pub"}},
	}
	annotateRouting(assets, map[string]*regionRoutes{"r": {
		explicit: map[string]string{"subnet-pub": "rtb-pub"},
		verdicts: map[string]routeVerdict{"rtb-pub": {public: "true", egress: egressIGW}},
	}})
	require.Equal(t, "true", assets[1].Metadata["in_public_subnet"])
}
