//go:build integration

package aws

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	et "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/collect"
)

func TestMixedAWSInventory(t *testing.T) {
	dir := os.Getenv("PERF_MIXED_INPUT_DIR")
	if dir == "" {
		t.Skip("requires mixed fixture output directory")
	}
	var instances []et.Instance
	var groups []et.SecurityGroup
	for _, c := range []struct {
		name, cidr string
		tokens     et.HttpTokensState
	}{{"exposed", "0.0.0.0/0", et.HttpTokensStateOptional}, {"restricted", "10.0.0.0/8", et.HttpTokensStateRequired}} {
		id := "sg-" + c.name
		groups = append(groups, et.SecurityGroup{GroupId: sdk.String(id), GroupName: sdk.String(c.name), IpPermissions: []et.IpPermission{{IpProtocol: sdk.String("tcp"), FromPort: sdk.Int32(22), ToPort: sdk.Int32(22), IpRanges: []et.IpRange{{CidrIp: sdk.String(c.cidr)}}}}})
		instances = append(instances, et.Instance{InstanceId: sdk.String("i-" + c.name), SecurityGroups: []et.GroupIdentifier{{GroupId: sdk.String(id)}}, State: &et.InstanceState{Name: et.InstanceStateNameRunning}, MetadataOptions: &et.InstanceMetadataOptionsResponse{HttpTokens: c.tokens, HttpEndpoint: et.InstanceMetadataEndpointStateEnabled}})
	}
	client := &fakeEC2{instancePages: []*ec2.DescribeInstancesOutput{{Reservations: []et.Reservation{{Instances: instances}}}}, sgPages: []*ec2.DescribeSecurityGroupsOutput{{SecurityGroups: groups}}}
	now := time.Now().UTC()
	a, e, err := collectInstances(t.Context(), client, "us-east-1", "100000000001", now, nil)
	require.NoError(t, err)
	sg, edges, err := collectSecurityGroups(t.Context(), client, "us-east-1", "100000000001", now)
	require.NoError(t, err)
	data, err := json.Marshal(collect.Result{Assets: append(a, sg...), Edges: append(e, edges...)})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "aws.json"), data, 0600))
}
