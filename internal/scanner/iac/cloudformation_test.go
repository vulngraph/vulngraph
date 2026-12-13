package iac

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// cfnOutcomes projects templates onto the resource model, translates them and
// runs the real live checks, like postureOutcomes does for Terraform.
func cfnOutcomes(t *testing.T, template string) map[string]map[string]Outcome {
	t.Helper()
	rs, ok := ParseCloudFormation("template.yaml", template)
	require.True(t, ok)
	out := map[string]map[string]Outcome{}
	for _, d := range Translate(rs) {
		tr := translators[d.Resource.Type]
		for _, c := range registry().All() {
			if !c.AppliesTo(d.Asset) {
				continue
			}
			key := d.Resource.ResourceKey()
			if out[key] == nil {
				out[key] = map[string]Outcome{}
			}
			out[key][c.ID] = outcome(c, tr, d.unknownChecks, d.Asset)
		}
	}
	return out
}

func requireCFN(t *testing.T, template, resource, check string, want Outcome) {
	t.Helper()
	got := cfnOutcomes(t, template)
	require.Contains(t, got, resource)
	require.Equal(t, want, got[resource][check], "%s on %s", check, resource)
}

const cfnBucket = `AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Data:
    Type: AWS::S3::Bucket
    Properties:
      VersioningConfiguration:
        Status: Enabled
      BucketEncryption:
        ServerSideEncryptionConfiguration:
          - ServerSideEncryptionByDefault:
              SSEAlgorithm: aws:kms
`

const cfnBareBucket = `Resources:
  Data:
    Type: AWS::S3::Bucket
`

func TestCloudFormation_S3(t *testing.T) {
	const b = "aws_s3_bucket.Data"
	requireCFN(t, cfnBucket, b, "aws-s3-no-versioning", OutcomeClean)
	requireCFN(t, cfnBareBucket, b, "aws-s3-no-versioning", OutcomeViolates)
	requireCFN(t, cfnBucket, b, "aws-s3-not-kms-encrypted", OutcomeClean)
	requireCFN(t, cfnBareBucket, b, "aws-s3-not-kms-encrypted", OutcomeViolates)
	requireCFN(t, `Resources:
  Data:
    Type: AWS::S3::Bucket
    Properties:
      VersioningConfiguration:
        Status: Suspended
`, b, "aws-s3-no-versioning", OutcomeUnknown)
}

func TestCloudFormation_IntrinsicsAreUnknown(t *testing.T) {
	requireCFN(t, `Resources:
  Data:
    Type: AWS::S3::Bucket
    Properties:
      VersioningConfiguration:
        Status: !Ref Status
`, "aws_s3_bucket.Data", "aws-s3-no-versioning", OutcomeUnknown)
	requireCFN(t, `{"Resources":{"Data":{"Type":"AWS::S3::Bucket","Properties":{"VersioningConfiguration":{"Status":{"Fn::If":["x","Enabled","Suspended"]}}}}}}`,
		"aws_s3_bucket.Data", "aws-s3-no-versioning", OutcomeUnknown)
}

func TestCloudFormation_SecurityGroup(t *testing.T) {
	const sg = "aws_security_group.Web"
	open := func(port string) string {
		return `Resources:
  Web:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: web
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: ` + port + `
          ToPort: ` + port + `
          CidrIp: 0.0.0.0/0
`
	}
	requireCFN(t, open("22"), sg, "aws-security-group-world-open-admin-port", OutcomeViolates)
	requireCFN(t, open("443"), sg, "aws-security-group-world-open-admin-port", OutcomeClean)
	requireCFN(t, `Resources:
  Web:
    Type: AWS::EC2::SecurityGroup
  Rule:
    Type: AWS::EC2::SecurityGroupIngress
`, sg, "aws-security-group-world-open-admin-port", OutcomeUnknown)
}

func TestCloudFormation_RDS(t *testing.T) {
	const db = "aws_db_instance.Db"
	requireCFN(t, `Resources:
  Db:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: mysql
      PubliclyAccessible: true
      StorageEncrypted: true
`, db, "aws-rds-publicly-accessible", OutcomeViolates)
	requireCFN(t, `Resources:
  Db:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: mysql
`, db, "aws-rds-publicly-accessible", OutcomeUnknown)
	requireCFN(t, `Resources:
  Db:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: mysql
`, db, "aws-rds-not-encrypted", OutcomeViolates)
}

func TestIsCloudFormation(t *testing.T) {
	require.True(t, IsCloudFormation(cfnBucket))
	require.False(t, IsCloudFormation("Resources:\n  a: 1\n"))
	require.False(t, IsCloudFormation("apiVersion: v1\nkind: Pod\n"))
	require.False(t, IsCloudFormation("::: not yaml :::\n\t- ["))
}

func TestScan_ReadsCloudFormationBesideTerraform(t *testing.T) {
	res := Scan(t.Context(), map[string]string{
		"main.tf":                  `resource "aws_ebs_volume" "v" { encrypted = false }`,
		"infra/template.yaml":      cfnBareBucket,
		"README.md":                "Resources",
		"deploy/other-config.yaml": "Resources:\n  a: 1\n",
	})
	require.Empty(t, res.ParseErrors)
	var files = map[string]bool{}
	for _, is := range res.Issues {
		files[is.File] = true
	}
	require.True(t, files["main.tf"])
	require.True(t, files["infra/template.yaml"], "the template's findings are attributed to its file")
}
