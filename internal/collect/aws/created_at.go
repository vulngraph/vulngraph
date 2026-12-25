package aws

import (
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

// createdAtKey is the metadata key for a resource's own creation time
// (RFC3339, UTC). Drift reads it to tell a resource created at its first
// sighting from one only newly readable to the connector. Absent means no
// creation time is known, never "created now". It is the API's own creation
// field unless createdAtSourceKey says how it was inferred.
const createdAtKey = "created_at"

// createdAtSourceKey names how created_at was inferred when the API reports no
// creation time for the type: "inferred:eni_attach" or
// "inferred:root_volume_attach" for an EC2 instance. Absent when created_at is
// the API's own field.
const createdAtSourceKey = "created_at_source"

// Sources of an inferred EC2 creation time.
const (
	createdFromENIAttach        = "inferred:eni_attach"
	createdFromRootVolumeAttach = "inferred:root_volume_attach"
)

// setCreatedAt records t as the resource's creation time; nil or zero records
// nothing.
func setCreatedAt(meta map[string]string, t *time.Time) {
	if t == nil || t.IsZero() {
		return
	}
	meta[createdAtKey] = t.UTC().Format(time.RFC3339)
}

// setInstanceCreatedAt records an EC2 instance's inferred creation time and
// how it was inferred. DescribeInstances has no creation time, and LaunchTime
// is the last start, which a stop and start moves. The primary network
// interface and the root EBS volume are attached at creation and stay
// attached, so the earlier of their attach times stands in for the creation.
// A root volume can be detached and replaced, so the time is labelled as an
// inference, never presented as the API's own. Nothing is recorded when
// neither attach time is reported.
func setInstanceCreatedAt(meta map[string]string, inst ec2types.Instance) {
	var earliest *time.Time
	var source string
	consider := func(t *time.Time, from string) {
		if t != nil && !t.IsZero() && (earliest == nil || t.Before(*earliest)) {
			earliest, source = t, from
		}
	}
	for _, eni := range inst.NetworkInterfaces {
		if eni.Attachment != nil && awssdk.ToInt32(eni.Attachment.DeviceIndex) == 0 {
			consider(eni.Attachment.AttachTime, createdFromENIAttach)
		}
	}
	root := awssdk.ToString(inst.RootDeviceName)
	for _, bd := range inst.BlockDeviceMappings {
		if bd.Ebs != nil && root != "" && awssdk.ToString(bd.DeviceName) == root {
			consider(bd.Ebs.AttachTime, createdFromRootVolumeAttach)
		}
	}
	if earliest == nil {
		return
	}
	setCreatedAt(meta, earliest)
	meta[createdAtSourceKey] = source
}
