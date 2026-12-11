package iac

import "testing"

func TestPosture_KMSKey(t *testing.T) {
	const k = "aws_kms_key.k"
	runPostureCases(t, []postureCase{
		{"rotation on", `resource "aws_kms_key" "k" { enable_key_rotation = true }`, k, "aws-kms-rotation-disabled", OutcomeClean},
		{"rotation off by default", `resource "aws_kms_key" "k" {}`, k, "aws-kms-rotation-disabled", OutcomeViolates},
		{"rotation unresolved", `resource "aws_kms_key" "k" { enable_key_rotation = var.rotate }`, k, "aws-kms-rotation-disabled", OutcomeUnknown},
		{"asymmetric keys do not rotate", `resource "aws_kms_key" "k" { customer_master_key_spec = "RSA_2048" }`, k, "aws-kms-rotation-disabled", OutcomeClean},
		{"single region", `resource "aws_kms_key" "k" {}`, k, "aws-kms-cmk-multi-region", OutcomeClean},
		{"multi region", `resource "aws_kms_key" "k" { multi_region = true }`, k, "aws-kms-cmk-multi-region", OutcomeViolates},
		{"enabled", `resource "aws_kms_key" "k" {}`, k, "aws-kms-cmk-not-enabled", OutcomeClean},
		{"disabled", `resource "aws_kms_key" "k" { is_enabled = false }`, k, "aws-kms-cmk-not-enabled", OutcomeViolates},
		{"not pending deletion", `resource "aws_kms_key" "k" {}`, k, "aws-kms-key-pending-deletion", OutcomeClean},
		{"key policy exposure is graded on the stored policy", `resource "aws_kms_key" "k" {}`, k, "aws-kms-key-policy-public", OutcomeUnknown},
	})
}

const trailBucket = `
resource "aws_s3_bucket" "trail" { bucket = "trail-logs" }
resource "aws_s3_bucket_versioning" "trail" {
  bucket = aws_s3_bucket.trail.id
  versioning_configuration { status = "Enabled" }
}
`

func TestPosture_CloudTrail(t *testing.T) {
	const tr = "aws_cloudtrail.t"
	secure := `resource "aws_cloudtrail" "t" {
  name                       = "org"
  s3_bucket_name             = "audit"
  enable_log_file_validation = true
  kms_key_id                 = "arn:aws:kms:us-east-1:111122223333:key/k"
  cloud_watch_logs_group_arn = "arn:aws:logs:us-east-1:111122223333:log-group:trail:*"
}`
	bare := trailBucket + `resource "aws_cloudtrail" "t" {
  name           = "org"
  s3_bucket_name = aws_s3_bucket.trail.id
  enable_logging = false
}`
	runPostureCases(t, []postureCase{
		{"validation", secure, tr, "aws-cloudtrail-no-log-validation", OutcomeClean},
		{"no validation", bare, tr, "aws-cloudtrail-no-log-validation", OutcomeViolates},
		{"kms", secure, tr, "aws-cloudtrail-no-kms-encryption", OutcomeClean},
		{"no kms", bare, tr, "aws-cloudtrail-no-kms-encryption", OutcomeViolates},
		{"cloudwatch", secure, tr, "aws-cloudtrail-no-cloudwatch-logs", OutcomeClean},
		{"no cloudwatch", bare, tr, "aws-cloudtrail-no-cloudwatch-logs", OutcomeViolates},
		{"logging", secure, tr, "aws-cloudtrail-not-logging", OutcomeClean},
		{"logging off", bare, tr, "aws-cloudtrail-not-logging", OutcomeViolates},
		{"declared bucket without access logging", bare, tr, "aws-cloudtrail-bucket-no-access-logging", OutcomeViolates},
		{"bucket not in this repository", secure, tr, "aws-cloudtrail-bucket-no-access-logging", OutcomeUnknown},
		{"mfa delete off but trail not logging", bare, tr, "aws-cloudtrail-bucket-no-mfa-delete", OutcomeClean},
	})
}

const openSearchSecure = `
resource "aws_opensearch_domain" "d" {
  domain_name    = "search"
  engine_version = "OpenSearch_2.11"
  vpc_options { subnet_ids = ["subnet-1", "subnet-2"] }
  encrypt_at_rest { enabled = true }
  node_to_node_encryption { enabled = true }
  domain_endpoint_options {
    enforce_https       = true
    tls_security_policy = "Policy-Min-TLS-1-2-PFS-2023-10"
  }
  advanced_security_options { enabled = true }
  cluster_config {
    instance_count           = 3
    zone_awareness_enabled   = true
    dedicated_master_enabled = true
    dedicated_master_count   = 3
  }
  log_publishing_options {
    log_type                 = "ES_APPLICATION_LOGS"
    cloudwatch_log_group_arn = "arn"
  }
  log_publishing_options {
    log_type                 = "AUDIT_LOGS"
    cloudwatch_log_group_arn = "arn"
  }
  log_publishing_options {
    log_type                 = "SEARCH_SLOW_LOGS"
    cloudwatch_log_group_arn = "arn"
  }
  log_publishing_options {
    log_type                 = "INDEX_SLOW_LOGS"
    cloudwatch_log_group_arn = "arn"
  }
}
`

const openSearchBare = `
resource "aws_opensearch_domain" "d" {
  domain_name = "search"
  encrypt_at_rest { enabled = false }
  node_to_node_encryption { enabled = false }
  domain_endpoint_options { enforce_https = false }
}
`

func TestPosture_OpenSearch(t *testing.T) {
	const d = "aws_opensearch_domain.d"
	runPostureCases(t, []postureCase{
		{"vpc", openSearchSecure, d, "aws-opensearch-domain-public", OutcomeClean},
		{"public endpoint", openSearchBare, d, "aws-opensearch-domain-public", OutcomeViolates},
		{"subnets unresolved", `resource "aws_opensearch_domain" "d" {
  vpc_options { subnet_ids = var.subnets }
}`, d, "aws-opensearch-domain-public", OutcomeUnknown},
		{"at rest", openSearchSecure, d, "aws-opensearch-not-encrypted-at-rest", OutcomeClean},
		{"not at rest", openSearchBare, d, "aws-opensearch-not-encrypted-at-rest", OutcomeViolates},
		{"at rest unset", `resource "aws_opensearch_domain" "d" {}`, d, "aws-opensearch-not-encrypted-at-rest", OutcomeUnknown},
		{"node to node", openSearchSecure, d, "aws-opensearch-no-node-to-node-encryption", OutcomeClean},
		{"no node to node", openSearchBare, d, "aws-opensearch-no-node-to-node-encryption", OutcomeViolates},
		{"current tls", openSearchSecure, d, "aws-opensearch-weak-tls-policy", OutcomeClean},
		{"https not enforced", openSearchBare, d, "aws-opensearch-weak-tls-policy", OutcomeViolates},
		{"fgac", openSearchSecure, d, "aws-opensearch-no-fine-grained-access-control", OutcomeClean},
		{"no fgac", openSearchBare, d, "aws-opensearch-no-fine-grained-access-control", OutcomeViolates},
		{"error logs", openSearchSecure, d, "aws-opensearch-error-logs-disabled", OutcomeClean},
		{"no error logs", openSearchBare, d, "aws-opensearch-error-logs-disabled", OutcomeViolates},
		{"audit logs", openSearchSecure, d, "aws-opensearch-audit-logs-disabled", OutcomeClean},
		{"no audit logs needs fgac to matter", openSearchBare, d, "aws-opensearch-audit-logs-disabled", OutcomeClean},
		{"slow logs", openSearchSecure, d, "aws-opensearch-slow-logs-disabled", OutcomeClean},
		{"no slow logs", openSearchBare, d, "aws-opensearch-slow-logs-disabled", OutcomeViolates},
		{"three nodes over zones", openSearchSecure, d, "aws-opensearch-too-few-data-nodes", OutcomeClean},
		{"one node by default", openSearchBare, d, "aws-opensearch-too-few-data-nodes", OutcomeViolates},
		{"dedicated masters", openSearchSecure, d, "aws-opensearch-too-few-dedicated-masters", OutcomeClean},
		{"no dedicated masters", openSearchBare, d, "aws-opensearch-too-few-dedicated-masters", OutcomeViolates},
		{"software update is the account's", openSearchSecure, d, "aws-opensearch-software-update-available", OutcomeUnknown},
	})
}

func TestPosture_SecretsManager(t *testing.T) {
	const s = "aws_secretsmanager_secret.s"
	runPostureCases(t, []postureCase{
		{"rotated", `resource "aws_secretsmanager_secret" "s" { name = "db" }
resource "aws_secretsmanager_secret_rotation" "r" {
  secret_id           = aws_secretsmanager_secret.s.id
  rotation_lambda_arn = "arn"
}`, s, "aws-secretsmanager-no-rotation", OutcomeClean},
		{"no rotation", `resource "aws_secretsmanager_secret" "s" { name = "db" }`, s, "aws-secretsmanager-no-rotation", OutcomeViolates},
		{"rotation target unresolved", `resource "aws_secretsmanager_secret" "s" { name = "db" }
resource "aws_secretsmanager_secret_rotation" "r" { secret_id = var.secret }`, s, "aws-secretsmanager-no-rotation", OutcomeUnknown},
	})
}

func TestPosture_SQSQueue(t *testing.T) {
	const q = "aws_sqs_queue.q"
	runPostureCases(t, []postureCase{
		{"kms", `resource "aws_sqs_queue" "q" { kms_master_key_id = "alias/sqs" }`, q, "aws-sqs-not-encrypted", OutcomeClean},
		{"sse off", `resource "aws_sqs_queue" "q" { sqs_managed_sse_enabled = false }`, q, "aws-sqs-not-encrypted", OutcomeViolates},
		{"sse left to AWS", `resource "aws_sqs_queue" "q" {}`, q, "aws-sqs-not-encrypted", OutcomeUnknown},
		{"no policy", `resource "aws_sqs_queue" "q" {}`, q, "aws-sqs-queue-policy-public", OutcomeClean},
		{"policy graded on the stored document", `resource "aws_sqs_queue" "q" {}
resource "aws_sqs_queue_policy" "p" {
  queue_url = aws_sqs_queue.q.id
  policy    = "{}"
}`, q, "aws-sqs-queue-policy-public", OutcomeUnknown},
	})
}

func TestPosture_ECRRepository(t *testing.T) {
	const e = "aws_ecr_repository.r"
	secure := `resource "aws_ecr_repository" "r" {
  name                 = "app"
  image_tag_mutability = "IMMUTABLE"
  image_scanning_configuration { scan_on_push = true }
}
resource "aws_ecr_lifecycle_policy" "p" {
  repository = aws_ecr_repository.r.name
  policy     = "{}"
}`
	runPostureCases(t, []postureCase{
		{"immutable", secure, e, "aws-ecr-mutable-image-tags", OutcomeClean},
		{"mutable by default", `resource "aws_ecr_repository" "r" {}`, e, "aws-ecr-mutable-image-tags", OutcomeViolates},
		{"mutability unresolved", `resource "aws_ecr_repository" "r" { image_tag_mutability = var.m }`, e, "aws-ecr-mutable-image-tags", OutcomeUnknown},
		{"lifecycle policy", secure, e, "aws-ecr-no-lifecycle-policy", OutcomeClean},
		{"no lifecycle policy", `resource "aws_ecr_repository" "r" { name = "app" }`, e, "aws-ecr-no-lifecycle-policy", OutcomeViolates},
		{"no repository policy", secure, e, "aws-ecr-repository-policy-public", OutcomeClean},
		{"registry scanning is the region's", secure, e, "aws-ecr-scanning-disabled", OutcomeUnknown},
	})
}
