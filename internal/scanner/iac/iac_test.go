package iac

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// ruleIDs returns the set of rule IDs present in the issues.
func ruleIDs(issues []Issue) map[string]Issue {
	m := map[string]Issue{}
	for _, i := range issues {
		m[i.RuleID] = i
	}
	return m
}

func TestScan_DetectsHighImpactMisconfigs(t *testing.T) {
	tf := `
resource "aws_s3_bucket" "public" {
  bucket = "my-public-bucket"
  acl    = "public-read"
}

resource "aws_s3_bucket_public_access_block" "weak" {
  bucket                  = aws_s3_bucket.public.id
  block_public_acls       = false
  block_public_policy     = true
  ignore_public_acls      = false
  restrict_public_buckets = true
}

resource "aws_security_group" "open_ssh" {
  name = "open-ssh"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "db" {
  identifier          = "prod"
  publicly_accessible = true
  storage_encrypted   = false
}

resource "aws_ebs_volume" "vol" {
  availability_zone = "us-east-1a"
  size              = 100
  encrypted         = false
}

resource "aws_kms_key" "k" {
  enable_key_rotation = false
}

resource "aws_iam_policy" "admin" {
  name   = "admin"
  policy = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
}

resource "aws_instance" "web" {
  ami                         = "ami-123"
  instance_type               = "t3.micro"
  associate_public_ip_address = true
}
`
	res := Scan(context.Background(), map[string]string{"main.tf": tf})
	require.Nil(t, res.ParseErrors)
	got := ruleIDs(res.Issues)

	for _, want := range []string{
		"iac-tf-s3-public-acl",
		"iac-tf-s3-public-access-block-disabled",
		"aws-security-group-world-open-admin-port",
		"aws-rds-publicly-accessible",
		"aws-rds-not-encrypted",
		"aws-ebs-unencrypted",
		"aws-kms-rotation-disabled",
		"aws-iam-policy-full-admin",
		"iac-tf-instance-public-ip",
	} {
		require.Contains(t, got, want, "expected rule %s to fire", want)
	}

	// The world-open SSH rule is judged by the live check, with its ID.
	sg := got["aws-security-group-world-open-admin-port"]
	require.Equal(t, "aws_security_group.open_ssh", sg.Resource)
	require.Equal(t, "security_group", sg.AssetType)
	require.Equal(t, "main.tf", sg.File)
	require.Positive(t, sg.Line)
	require.Positive(t, res.Evaluated)
	require.Positive(t, res.Unknown, "runtime-only checks are unknown on a declaration, never clean")
}

// Conservative-by-design: an attribute that references a variable with no
// value is unknown, so no rule fires on a guess about it.
func TestScan_IgnoresUnreadableAndSafeConfigs(t *testing.T) {
	tf := `
variable "public" { type = bool }

resource "aws_s3_bucket" "safe" {
  bucket = "locked"
  acl    = "private"
}

resource "aws_db_instance" "safe" {
  identifier          = "prod"
  publicly_accessible = var.public
  storage_encrypted   = true
}

resource "aws_security_group" "internal" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
`
	res := Scan(context.Background(), map[string]string{"safe.tf": tf})
	require.Nil(t, res.ParseErrors)
	got := ruleIDs(res.Issues)
	for _, absent := range []string{
		"iac-tf-s3-public-acl", "aws-rds-publicly-accessible", "aws-rds-not-encrypted",
		"aws-security-group-world-open-admin-port", "aws-sg-open-all-ports",
	} {
		require.NotContains(t, got, absent)
	}
}

func TestScan_ReportsParseErrors(t *testing.T) {
	res := Scan(context.Background(), map[string]string{"broken.tf": `resource "aws_s3_bucket" "x" {`})
	require.Empty(t, res.Issues)
	require.Contains(t, res.ParseErrors, "broken.tf")
}

// Nested literal for expressions expand exponentially: evaluated, this
// attribute builds 20^8 elements. A for expression is never evaluated, and the
// attribute is unknown, so a check that needs it raises nothing on a guess.
func TestParseHCL_NestedForNotEvaluated(t *testing.T) {
	r := "[" + strings.Repeat("1,", 19) + "1]"
	expr := "1"
	for range 8 {
		expr = "[for x in " + r + " : " + expr + "]"
	}
	tf := `
resource "aws_db_instance" "db" {
  publicly_accessible = true
  storage_encrypted   = ` + expr + `
  identifier          = "%{for x in ["a", "b"]}${x}%{endfor}"
}
`
	type parsed struct {
		rs  []Resource
		err error
	}
	done := make(chan parsed, 1)
	go func() {
		rs, err := ParseHCL("bomb.tf", tf)
		done <- parsed{rs, err}
	}()
	select {
	case p := <-done:
		require.NoError(t, p.err)
		rs := p.rs
		require.Len(t, rs, 1)
		require.NotContains(t, rs[0].Attrs, "storage_encrypted")
		require.NotContains(t, rs[0].Attrs, "identifier", "a template for directive is a for expression too")
		require.Equal(t, Value{Kind: "bool", Bool: true}, rs[0].Attrs["publicly_accessible"])
	case <-time.After(5 * time.Second):
		t.Fatal("ParseHCL evaluated the nested for expression")
	}
}

// A bespoke rule that stays silent on an attribute it could not read did not
// decide: its finding is undecided, never fixed.
func TestScan_BespokeRulesReportUndecided(t *testing.T) {
	res := Scan(context.Background(), map[string]string{"main.tf": `
variable "acl" {}
variable "pub" {}
resource "aws_s3_bucket" "b" { acl = var.acl }
resource "aws_s3_bucket_public_access_block" "p" {
  bucket            = "b"
  block_public_acls = var.pub
}
resource "aws_instance" "i" { associate_public_ip_address = var.pub }
resource "aws_instance" "ok" { associate_public_ip_address = false }
`})
	undecided := map[IssueKey]bool{}
	for _, k := range res.Undecided {
		undecided[k] = true
	}
	for _, k := range []IssueKey{
		{"aws_s3_bucket.b", "iac-tf-s3-public-acl"},
		{"aws_s3_bucket_public_access_block.p", "iac-tf-s3-public-access-block-disabled"},
		{"aws_instance.i", "iac-tf-instance-public-ip"},
	} {
		require.True(t, undecided[k], "%v", k)
	}
	require.False(t, undecided[IssueKey{"aws_instance.ok", "iac-tf-instance-public-ip"}], "a known value decides")
	for _, r := range bespokeRules {
		require.True(t, BespokeRuleIDs[r.id], r.id)
	}
}

// A value of the wrong kind is converted the way Terraform converts it, and
// one Terraform would reject leaves the rule undecided rather than silent.
func TestScan_BespokeRulesConvertKinds(t *testing.T) {
	res := Scan(context.Background(), map[string]string{"main.tf": `
resource "aws_s3_bucket_public_access_block" "s" {
  bucket            = "b"
  block_public_acls = "false"
}
resource "aws_instance" "s" { associate_public_ip_address = "true" }
resource "aws_instance" "l" { associate_public_ip_address = ["true"] }
resource "aws_instance" "y" { associate_public_ip_address = "yes" }
`})
	got := ruleIDs(res.Issues)
	require.Equal(t, "aws_s3_bucket_public_access_block.s", got["iac-tf-s3-public-access-block-disabled"].Resource)
	fired := map[string]bool{}
	for _, is := range res.Issues {
		fired[is.Resource+" "+is.RuleID] = true
	}
	require.True(t, fired["aws_instance.s iac-tf-instance-public-ip"])
	undecided := map[IssueKey]bool{}
	for _, k := range res.Undecided {
		undecided[k] = true
	}
	require.True(t, undecided[IssueKey{"aws_instance.l", "iac-tf-instance-public-ip"}])
	require.True(t, undecided[IssueKey{"aws_instance.y", "iac-tf-instance-public-ip"}])
}
