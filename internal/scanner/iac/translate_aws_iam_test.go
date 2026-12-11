package iac

import "testing"

func TestPosture_IAMPolicy(t *testing.T) {
	const p = "aws_iam_policy.p"
	admin := `resource "aws_iam_policy" "p" {
  name   = "admin"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
}`
	scoped := `resource "aws_iam_policy" "p" {
  name   = "reader"
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = ["s3:GetObject"], Resource = "arn:aws:s3:::b/*" }] })
}`
	wide := `resource "aws_iam_policy" "p" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = ["s3:*", "kms:Decrypt"], Resource = "*" }] })
}`
	fromData := `resource "aws_iam_policy" "p" { policy = data.aws_iam_policy_document.d.json }`
	runPostureCases(t, []postureCase{
		{"full admin", admin, p, "aws-iam-policy-full-admin", OutcomeViolates},
		{"scoped", scoped, p, "aws-iam-policy-full-admin", OutcomeClean},
		{"document from a data source", fromData, p, "aws-iam-policy-full-admin", OutcomeUnknown},
		{"service wildcard", wide, p, "aws-iam-policy-service-wildcard", OutcomeViolates},
		{"no service wildcard", scoped, p, "aws-iam-policy-service-wildcard", OutcomeClean},
		{"kms decrypt on every key", wide, p, "aws-iam-policy-kms-decrypt-all", OutcomeViolates},
		{"no kms decrypt", scoped, p, "aws-iam-policy-kms-decrypt-all", OutcomeClean},
	})
}

func TestPosture_IAMRoleTrust(t *testing.T) {
	const r = "aws_iam_role.r"
	runPostureCases(t, []postureCase{
		{"anyone may assume", `resource "aws_iam_role" "r" {
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = { AWS = "*" }, Action = "sts:AssumeRole" }] })
}`, r, "aws-iam-public-trust-policy", OutcomeViolates},
		{"service trust", `resource "aws_iam_role" "r" {
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }] })
}`, r, "aws-iam-public-trust-policy", OutcomeClean},
		{"trust from a data source", `resource "aws_iam_role" "r" { assume_role_policy = data.aws_iam_policy_document.t.json }`, r,
			"aws-iam-public-trust-policy", OutcomeUnknown},
		{"policy-list checks need the collected policies", `resource "aws_iam_role" "r" {
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::111122223333:root" }, Action = "sts:AssumeRole" }] })
}`, r, "aws-iam-role-cross-account-readonlyaccess", OutcomeUnknown},
	})
}
