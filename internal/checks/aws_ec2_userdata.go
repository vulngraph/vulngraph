package checks

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

var awsEC2UserDataSecret = Check{
	ID:          "aws-ec2-userdata-secret",
	Title:       "EC2 instance user data contains a credential",
	Description: "The instance's user data holds a recognisable credential (cloud key pair, token or private key). User data is readable by anyone who can call ec2:DescribeInstanceAttribute and by every process on the host through the metadata service.",
	Remediation: "Move the credential to Secrets Manager or SSM Parameter Store, fetch it at boot through the instance role, and rotate the exposed value.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityHigh,
	Provider:    asset.ProviderAWS,
	AssetType:   "ec2_instance",
	Violates:    func(a asset.Asset) bool { return a.Metadata["userdata_secrets"] != "" },
	EvidenceFor: func(a asset.Asset) map[string]string {
		return map[string]string{"credentials": a.Metadata["userdata_secrets"]}
	},
}
