package iac

import "testing"

const s3Hardened = `
resource "aws_s3_bucket" "b" { bucket = "logs" }
resource "aws_s3_bucket_public_access_block" "b" {
  bucket                  = aws_s3_bucket.b.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_server_side_encryption_configuration" "b" {
  bucket = aws_s3_bucket.b.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "aws:kms" }
  }
}
resource "aws_s3_bucket_versioning" "b" {
  bucket = "logs"
  versioning_configuration {
    status     = "Enabled"
    mfa_delete = "Enabled"
  }
}
resource "aws_s3_bucket_logging" "b" {
  bucket        = aws_s3_bucket.b.id
  target_bucket = "audit"
  target_prefix = "logs/"
}
resource "aws_s3_bucket_lifecycle_configuration" "b" {
  bucket = aws_s3_bucket.b.id
  rule {
    id     = "expire"
    status = "Enabled"
  }
}
`

const s3Bare = `resource "aws_s3_bucket" "b" { bucket = "bare" }`

const s3Legacy = `
resource "aws_s3_bucket" "b" {
  bucket = "legacy"
  acl    = "public-read"
  website { index_document = "index.html" }
  versioning {
    enabled    = true
    mfa_delete = false
  }
  lifecycle_rule { enabled = false }
}
`

// A bucket split resource whose target cannot be resolved may configure any
// bucket, so the merged settings are unknown rather than defaulted.
const s3Uncertain = `
resource "aws_s3_bucket" "b" { bucket = "maybe" }
resource "aws_s3_bucket_versioning" "v" {
  bucket = var.bucket
  versioning_configuration { status = "Enabled" }
}
resource "aws_s3_bucket_logging" "l" {
  bucket        = module.x.bucket
  target_bucket = "audit"
}
resource "aws_s3_bucket_public_access_block" "p" {
  bucket            = aws_s3_bucket.b.id
  block_public_acls = var.block
}
`

func TestPosture_S3Bucket(t *testing.T) {
	const b = "aws_s3_bucket.b"
	runPostureCases(t, []postureCase{
		{"versioned", s3Hardened, b, "aws-s3-no-versioning", OutcomeClean},
		{"unversioned", s3Bare, b, "aws-s3-no-versioning", OutcomeViolates},
		{"versioning target unknown", s3Uncertain, b, "aws-s3-no-versioning", OutcomeUnknown},
		{"mfa delete on", s3Hardened, b, "aws-s3-mfa-delete-disabled", OutcomeClean},
		{"mfa delete off", s3Legacy, b, "aws-s3-mfa-delete-disabled", OutcomeViolates},
		{"mfa delete unknown", s3Uncertain, b, "aws-s3-mfa-delete-disabled", OutcomeUnknown},
		{"logging on", s3Hardened, b, "aws-s3-access-logging-disabled", OutcomeClean},
		{"logging off", s3Bare, b, "aws-s3-access-logging-disabled", OutcomeViolates},
		{"logging target unknown", s3Uncertain, b, "aws-s3-access-logging-disabled", OutcomeUnknown},
		{"kms encryption", s3Hardened, b, "aws-s3-not-kms-encrypted", OutcomeClean},
		{"default SSE-S3", s3Bare, b, "aws-s3-not-kms-encrypted", OutcomeViolates},
		{"default encryption always on", s3Bare, b, "aws-s3-no-default-encryption", OutcomeClean},
		{"no website", s3Bare, b, "aws-s3-website-enabled", OutcomeClean},
		{"legacy website", s3Legacy, b, "aws-s3-website-enabled", OutcomeViolates},
		{"lifecycle rule", s3Hardened, b, "aws-s3-no-lifecycle", OutcomeClean},
		{"no enabled lifecycle rule", s3Legacy, b, "aws-s3-no-lifecycle", OutcomeViolates},
		{"private acl", s3Bare, b, "aws-s3-acls-in-use", OutcomeClean},
		{"public-read acl grants a non-owner", s3Legacy, b, "aws-s3-acls-in-use", OutcomeViolates},
		{"bucket block complete", s3Hardened, b, "aws-s3-bucket-bpa-incomplete", OutcomeClean},
		{"bucket block flag unknown", s3Uncertain, b, "aws-s3-bucket-bpa-incomplete", OutcomeUnknown},
		// Effective exposure needs the account's block and AWS's policy status.
		{"exposure needs the account", s3Hardened, b, "aws-s3-public-bucket", OutcomeUnknown},
		{"public read needs the account", s3Legacy, b, "aws-s3-public-read", OutcomeUnknown},
		{"tls policy needs the stored policy", s3Hardened, b, "aws-s3-no-tls-enforcement", OutcomeUnknown},
	})
}
