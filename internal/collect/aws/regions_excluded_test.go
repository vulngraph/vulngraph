package aws

import (
	"context"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/stretchr/testify/require"
)

func TestWithoutExcluded(t *testing.T) {
	regions := []string{"eu-west-1", "me-south-1", "us-east-1"}
	require.Equal(t, regions, withoutExcluded(map[string]string{}, regions), "nothing excluded")
	require.Equal(t, []string{"eu-west-1", "us-east-1"},
		withoutExcluded(map[string]string{excludedRegionsKey: " me-south-1 ,ap-east-1"}, regions))
	require.Equal(t, []string{"eu-west-1", "me-south-1", "us-east-1"}, regions, "the input is not modified")
}

// An excluded region is not read at all: no asset comes from it, and it is
// neither unread nor unreachable, so it does not make the sweep partial.
func TestCollect_ExcludedRegionIsNotRead(t *testing.T) {
	f := &fakeEC2{
		regionsOut: &ec2.DescribeRegionsOutput{Regions: []ec2types.Region{
			{RegionName: awssdk.String("eu-west-1")},
			{RegionName: awssdk.String("me-south-1")},
		}},
		sgPages: []*ec2.DescribeSecurityGroupsOutput{
			{SecurityGroups: []ec2types.SecurityGroup{{GroupId: awssdk.String("sg-euw1")}}},
			{SecurityGroups: []ec2types.SecurityGroup{{GroupId: awssdk.String("sg-mes1")}}},
		},
		instancePages: []*ec2.DescribeInstancesOutput{{}, {}},
	}
	c := &Collector{newClient: func(context.Context, map[string]string) (ec2API, string, error) {
		return f, "eu-west-1", nil
	}}

	res, err := c.Collect(context.Background(), map[string]string{"region": "eu-west-1", excludedRegionsKey: "me-south-1"})
	require.NoError(t, err)
	for _, a := range res.Assets {
		require.NotEqual(t, "me-south-1", a.Region, "nothing is read from an excluded region")
	}
	require.NotContains(t, res.UnreadScopes, "me-south-1")
	require.NotContains(t, res.UnreachableScopes, "me-south-1")
}
