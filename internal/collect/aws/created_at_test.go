package aws

import (
	"context"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	"github.com/stretchr/testify/require"
)

var createdAtTest = time.Date(2025, 3, 4, 5, 6, 7, 0, time.UTC)

func TestSetCreatedAt(t *testing.T) {
	meta := map[string]string{}
	setCreatedAt(meta, nil)
	setCreatedAt(meta, &time.Time{})
	require.NotContains(t, meta, createdAtKey, "no creation time is recorded as none, never as now")
	local := createdAtTest.In(time.FixedZone("x", 3600))
	setCreatedAt(meta, &local)
	require.Equal(t, "2025-03-04T05:06:07Z", meta[createdAtKey], "RFC3339 in UTC, as drift parses it")
}

// DescribeVolumes reports CreateTime, so a volume's first sighting can be
// told apart from its creation.
func TestCollectVolumes_RecordsCreateTime(t *testing.T) {
	f := &fakeEC2{volumes: []ec2types.Volume{
		{VolumeId: awssdk.String("vol-1"), CreateTime: &createdAtTest},
		{VolumeId: awssdk.String("vol-2")},
	}}
	got, err := collectVolumes(context.Background(), f, "eu-west-1", "111", time.Now())
	require.NoError(t, err)
	byID := map[string]map[string]string{}
	for _, a := range got {
		byID[a.ID] = a.Metadata
	}
	require.Equal(t, "2025-03-04T05:06:07Z", byID["vol-1"][createdAtKey])
	require.NotContains(t, byID["vol-2"], createdAtKey)
}

// LaunchTime is the last start; the primary interface and root volume stay
// attached from creation, so the earlier attach time is the creation.
func TestInstanceCreatedAt(t *testing.T) {
	later := createdAtTest.Add(time.Hour)
	restarted := createdAtTest.Add(30 * 24 * time.Hour)
	inst := ec2types.Instance{
		LaunchTime:     &restarted,
		RootDeviceName: awssdk.String("/dev/xvda"),
		BlockDeviceMappings: []ec2types.InstanceBlockDeviceMapping{
			{DeviceName: awssdk.String("/dev/xvdb"), Ebs: &ec2types.EbsInstanceBlockDevice{AttachTime: awssdk.Time(createdAtTest.Add(-time.Hour))}},
			{DeviceName: awssdk.String("/dev/xvda"), Ebs: &ec2types.EbsInstanceBlockDevice{AttachTime: &later}},
		},
		NetworkInterfaces: []ec2types.InstanceNetworkInterface{
			{Attachment: &ec2types.InstanceNetworkInterfaceAttachment{DeviceIndex: awssdk.Int32(1), AttachTime: awssdk.Time(createdAtTest.Add(-2 * time.Hour))}},
			{Attachment: &ec2types.InstanceNetworkInterfaceAttachment{DeviceIndex: awssdk.Int32(0), AttachTime: &createdAtTest}},
		},
	}
	meta := map[string]string{}
	setInstanceCreatedAt(meta, inst)
	require.Equal(t, "2025-03-04T05:06:07Z", meta[createdAtKey], "the primary interface's attach time, not a secondary device's or the launch")
	require.Equal(t, createdFromENIAttach, meta[createdAtSourceKey], "an inferred creation time says how it was inferred")

	rootOnly := ec2types.Instance{RootDeviceName: awssdk.String("/dev/xvda"), BlockDeviceMappings: inst.BlockDeviceMappings}
	meta = map[string]string{}
	setInstanceCreatedAt(meta, rootOnly)
	require.Equal(t, createdFromRootVolumeAttach, meta[createdAtSourceKey])

	meta = map[string]string{}
	setInstanceCreatedAt(meta, ec2types.Instance{LaunchTime: &restarted})
	require.Empty(t, meta, "LaunchTime alone is not a creation time")
}

func TestCreatedAtOnCommonTypes(t *testing.T) {
	cluster := eksClusterAsset(&ekstypes.Cluster{CreatedAt: &createdAtTest}, "c", "eu-west-1", "111", time.Now())
	require.Equal(t, "2025-03-04T05:06:07Z", cluster.Metadata[createdAtKey], "EKS")

	f := &fakeEC2{instancePages: []*ec2.DescribeInstancesOutput{{Reservations: []ec2types.Reservation{{Instances: []ec2types.Instance{{
		InstanceId: awssdk.String("i-1"), State: &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
		NetworkInterfaces: []ec2types.InstanceNetworkInterface{
			{Attachment: &ec2types.InstanceNetworkInterfaceAttachment{DeviceIndex: awssdk.Int32(0), AttachTime: &createdAtTest}},
		},
	}}}}}}}
	c := &Collector{newClient: func(context.Context, map[string]string) (ec2API, string, error) { return f, "eu-west-1", nil }}
	res, err := c.Collect(context.Background(), map[string]string{"region": "eu-west-1"})
	require.NoError(t, err)
	for _, a := range res.Assets {
		if a.ID == "i-1" {
			require.Equal(t, "2025-03-04T05:06:07Z", a.Metadata[createdAtKey], "EC2")
			require.Equal(t, createdFromENIAttach, a.Metadata[createdAtSourceKey])
			return
		}
	}
	t.Fatal("instance not collected")
}
