package aws

import (
	"context"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
	"github.com/stretchr/testify/require"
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
	tgs := &fakeTargetGroups{lbsByTG: map[string][]string{ecsTestTG: {ecsTestLB}}}

	assets, _, _, err := collectECSResources(context.Background(), f, tgs, "eu-west-1", "1", time.Now())
	require.NoError(t, err)
	services := byTypeOf(assets)["ecs_service"]
	require.Len(t, services, 2)
	require.Equal(t, "sg-0example1,sg-0example2", services[0].Metadata["security_groups"])
	require.Equal(t, "subnet-0a,subnet-0b", services[0].Metadata["subnet_ids"])
	require.NotContains(t, services[1].Metadata, "security_groups",
		"a bridge/host task uses the host's interfaces: its groups are unknown here, not none")
}
