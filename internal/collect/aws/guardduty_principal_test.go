package aws

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// The live shape: GuardDuty names an assumed role by its bare name, so the
// path-less ARN accessKeyPrincipal builds missed every role created under a
// path: SSO permission-set roles (aws-reserved/sso.amazonaws.com/) and
// service-linked roles (aws-service-role/<service>/). An anomalous-API finding
// on an SSO admin role read as unowned, unclassified and not in the graph.
// Role and user names are unique per account whatever the path, so the
// finding joins the inventoried ARN; an SSO role this sweep did not inventory
// joins by the fixed path its name implies.
func TestBindGuardDutyPrincipals_JoinsPathedPrincipals(t *testing.T) {
	const acct = "111111111111"
	arn := func(rest string) string { return "arn:aws:iam::" + acct + ":" + rest }
	assets := []asset.Asset{
		{ID: arn("role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0example"), Type: "iam_role"},
		{ID: arn("role/aws-service-role/cloudtrail.amazonaws.com/AWSServiceRoleForCloudTrail"), Type: "iam_role"},
		{ID: arn("role/plain"), Type: "iam_role"},
		{ID: arn("user/ops/alice"), Type: "iam_user"},
		{ID: "arn:aws:iam::222222222222:role/teams/other", Type: "iam_role"},
	}
	gd := func(id, typ string) finding.Finding {
		return finding.Finding{ID: "f-" + id, Source: "aws_guardduty", ResourceID: id, ResourceType: typ}
	}
	findings := []finding.Finding{
		gd(arn("role/AWSReservedSSO_Admin_0example"), "iam_role"),
		gd(arn("role/AWSServiceRoleForCloudTrail"), "iam_role"),
		gd(arn("role/plain"), "iam_role"),
		gd(arn("user/alice"), "iam_user"),
		gd(arn("role/AWSReservedSSO_NotSwept_0example"), "iam_role"),
		gd(arn("role/other"), "iam_role"), // the same name in another account does not join
		gd(arn("role/unknown"), "iam_role"),
		{ID: "cspm", Source: "cspm", ResourceID: arn("role/AWSServiceRoleForCloudTrail"), ResourceType: "iam_role"},
	}
	ids := make([]string, len(findings))
	for i, f := range findings {
		ids[i] = f.ID
	}

	bindGuardDutyPrincipals(findings, assets)

	got := make([]string, len(findings))
	for i, f := range findings {
		got[i] = f.ResourceID
		require.Equal(t, ids[i], f.ID, "the finding keeps its identity")
	}
	require.Equal(t, []string{
		arn("role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0example"),
		arn("role/aws-service-role/cloudtrail.amazonaws.com/AWSServiceRoleForCloudTrail"),
		arn("role/plain"),
		arn("user/ops/alice"),
		arn("role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_NotSwept_0example"),
		arn("role/other"),
		arn("role/unknown"),
		arn("role/AWSServiceRoleForCloudTrail"),
	}, got)
}
