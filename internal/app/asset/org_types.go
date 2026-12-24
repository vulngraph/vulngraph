package asset

// The AWS Organizations posture asset types the AWS collector emits from the
// management account (internal/collect/aws/org_posture.go): one per
// organization, one per active member account. Shared so a reader elsewhere
// cannot drift from the collector's spelling.
const (
	TypeAWSOrganization = "aws_organization"
	TypeAWSOrgAccount   = "aws_org_account"
)
