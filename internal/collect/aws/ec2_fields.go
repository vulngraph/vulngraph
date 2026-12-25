package aws

import (
	"strings"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

// Small accessors over EC2 response fields shared by the EC2 collectors.

func tagMap(tags []ec2types.Tag) map[string]string {
	if len(tags) == 0 {
		return nil
	}
	m := make(map[string]string, len(tags))
	for _, t := range tags {
		m[awssdk.ToString(t.Key)] = awssdk.ToString(t.Value)
	}
	return m
}

func nameTag(tags []ec2types.Tag, fallback string) string {
	for _, t := range tags {
		if awssdk.ToString(t.Key) == "Name" {
			return awssdk.ToString(t.Value)
		}
	}
	return fallback
}

// arnAccount extracts the account ID from an IAM role ARN.
// arn:aws:iam::<account>:role/<name>
func arnAccount(arn string) string {
	count := 0
	start := 0
	for i := 0; i < len(arn); i++ {
		if arn[i] == ':' {
			count++
			if count == 4 {
				start = i + 1
			}
			if count == 5 {
				return arn[start:i]
			}
		}
	}
	return ""
}

// launchTime returns inst.LaunchTime as a RFC3339 string, or "" when nil.
func launchTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// iamProfileARN extracts the ARN from an EC2 IamInstanceProfile reference, or
// returns "" when no profile is attached.
func iamProfileARN(p *ec2types.IamInstanceProfile) string {
	if p == nil {
		return ""
	}
	return awssdk.ToString(p.Arn)
}

// ec2HttpTokens returns the IMDSv2 enforcement status from instance metadata
// options: "required" = IMDSv2 enforced (safe), "optional" = IMDSv1 still
// allowed (SSRF risk).
//
// The bool is false when DescribeInstances returned no MetadataOptions at
// all — nothing was observed, and the caller omits the key rather than
// defaulting to "optional", which would manufacture the exact violation
// aws-ec2-imdsv2-not-required fires on out of a collection gap.
func ec2HttpTokens(opts *ec2types.InstanceMetadataOptionsResponse) (string, bool) {
	if opts == nil {
		return "", false
	}
	return string(opts.HttpTokens), true
}

func sgCSV(groups []ec2types.GroupIdentifier) string {
	ids := make([]string, 0, len(groups))
	for _, g := range groups {
		if id := awssdk.ToString(g.GroupId); id != "" {
			ids = append(ids, id)
		}
	}
	return strings.Join(ids, ",")
}
