package aws

import (
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

// createdAtKey is the metadata key for a resource's own creation time
// (RFC3339, UTC), as the API reports it. Drift reads it to tell a resource
// created at its first sighting from one only newly readable to the
// connector. Absent means the API gave none, never "created now".
const createdAtKey = "created_at"

// setCreatedAt records t as the resource's creation time; nil or zero records
// nothing.
func setCreatedAt(meta map[string]string, t *time.Time) {
	if t == nil || t.IsZero() {
		return
	}
	meta[createdAtKey] = t.UTC().Format(time.RFC3339)
}

// instanceCreatedAt is when an EC2 instance was created. DescribeInstances
// has no creation time, and LaunchTime is the last start, which a stop and
// start moves. The primary network interface and the root EBS volume are
// attached at creation and stay attached, so the earlier of their attach
// times is the creation; nil when neither is reported.
func instanceCreatedAt(inst ec2types.Instance) *time.Time {
	var earliest *time.Time
	consider := func(t *time.Time) {
		if t != nil && !t.IsZero() && (earliest == nil || t.Before(*earliest)) {
			earliest = t
		}
	}
	for _, eni := range inst.NetworkInterfaces {
		if eni.Attachment != nil && awssdk.ToInt32(eni.Attachment.DeviceIndex) == 0 {
			consider(eni.Attachment.AttachTime)
		}
	}
	root := awssdk.ToString(inst.RootDeviceName)
	for _, bd := range inst.BlockDeviceMappings {
		if bd.Ebs != nil && root != "" && awssdk.ToString(bd.DeviceName) == root {
			consider(bd.Ebs.AttachTime)
		}
	}
	return earliest
}
