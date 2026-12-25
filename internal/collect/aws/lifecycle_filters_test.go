package aws

import (
	"context"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/kinesis"
	kinesistypes "github.com/aws/aws-sdk-go-v2/service/kinesis/types"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/stretchr/testify/require"
)

// "More streams" with no token to read them is a cut listing: an error, so
// kinesis:streams is not claimed complete and nothing it missed retires.
func TestKinesis_MoreStreamsWithoutTokenIsAnError(t *testing.T) {
	f := &fakeKinesis{pages: []*kinesis.ListStreamsOutput{{
		StreamSummaries: []kinesistypes.StreamSummary{{StreamName: awssdk.String("a"), StreamARN: awssdk.String("arn:a")}},
		HasMoreStreams:  awssdk.Bool(true),
	}}}
	_, err := collectKinesisStreams(context.Background(), f, "r", "111111111111", time.Now())
	require.Error(t, err)
}

// A directory bucket AWS places in another region is stored under that
// region, where only that region's claim covers it.
func TestS3DirectoryBuckets_StoredUnderTheirOwnRegion(t *testing.T) {
	f := &fakeDirectoryBuckets{buckets: []s3types.Bucket{
		{Name: awssdk.String("here--use1-az4--x-s3")},
		{Name: awssdk.String("there--usw2-az1--x-s3"), BucketRegion: awssdk.String("us-west-2")},
	}}
	got, err := listS3DirectoryBuckets(context.Background(), f, "us-east-1", "111111111111", time.Now())
	require.NoError(t, err)
	regions := map[string]string{}
	for _, a := range got {
		regions[a.Name] = a.Region
	}
	require.Equal(t, "us-east-1", regions["here--use1-az4--x-s3"])
	require.Equal(t, "us-west-2", regions["there--usw2-az1--x-s3"])
	require.Equal(t, 1, countTypesIn(got, "s3_directory_bucket", "us-east-1"), "the region's claim counts its own buckets only")
}

// The default event bus is emitted only when it carries a policy, so the
// EventBridge listing is not complete for eventbridge_bus and must not claim:
// a claim would retire every policy-less default bus.
func TestEventBridge_NotClaimedComplete(t *testing.T) {
	for _, svc := range regionalServices {
		if svc.name == "eventbridge" {
			require.Empty(t, svc.family)
		}
	}
}

// A collector whose family is claimed complete retires every stored object it
// leaves out, so its state filter may drop only states that mean gone. These
// walk every value of each state enum: a state AWS adds later fails here until
// someone decides which side it is on.

func TestSpotFleetStateFilter_KeepsEveryLiveState(t *testing.T) {
	live := map[ec2types.BatchState]bool{
		ec2types.BatchStateSubmitted: true, ec2types.BatchStateActive: true, ec2types.BatchStateModifying: true,
		// Cancelled, but its instances still run.
		ec2types.BatchStateCancelledRunning: true,
		// Gone or going: no instance remains or will.
		ec2types.BatchStateCancelledTerminatingInstances: false, ec2types.BatchStateCancelled: false, ec2types.BatchStateFailed: false,
	}
	for _, state := range ec2types.BatchState("").Values() {
		want, decided := live[state]
		require.True(t, decided, "spot fleet state %q has no decision", state)
		f := &fakeLaunchTemplates{fleets: []ec2types.SpotFleetRequestConfig{{
			SpotFleetRequestId: awssdk.String("sfr-1"), SpotFleetRequestState: state,
			SpotFleetRequestConfig: &ec2types.SpotFleetRequestConfigData{},
		}}}
		got, err := readSpotFleetRequests(context.Background(), f, "r", "111111111111", time.Now())
		require.NoError(t, err)
		require.Equal(t, want, len(got) == 1, "state %q", state)
	}
}

func TestTransitGatewayStateFilter_KeepsEveryLiveState(t *testing.T) {
	gone := map[ec2types.TransitGatewayState]bool{ec2types.TransitGatewayStateDeleted: true, ec2types.TransitGatewayStateDeleting: true}
	for _, state := range ec2types.TransitGatewayState("").Values() {
		f := &fakeEC2Network{tgws: []ec2types.TransitGateway{{
			TransitGatewayId: awssdk.String("tgw-1"), OwnerId: awssdk.String("111111111111"), State: state,
		}}}
		got, err := readTransitGateways(context.Background(), f, "r", "111111111111", time.Now())
		require.NoError(t, err)
		require.Equal(t, !gone[state], len(got) == 1, "state %q", state)
	}
}

func TestVPNStateFilter_KeepsEveryLiveState(t *testing.T) {
	gone := map[ec2types.VpnState]bool{ec2types.VpnStateDeleted: true, ec2types.VpnStateDeleting: true}
	for _, state := range ec2types.VpnState("").Values() {
		f := &fakeEC2Network{vpns: []ec2types.VpnConnection{{VpnConnectionId: awssdk.String("vpn-1"), State: state}}}
		got, err := readVPNConnections(context.Background(), f, "r", "111111111111", time.Now())
		require.NoError(t, err)
		require.Equal(t, !gone[state], len(got) == 1, "state %q", state)
	}
}
