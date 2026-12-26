# Optional graph snapshot store for the worker: private, encrypted with its own rotating KMS key, TLS-only and
# versioned. Only the worker task role may read and write under the prefix, granted by the bucket and key
# policies; nothing else in the account can decrypt the objects without being added to the key policy.

locals {
  snapshot      = var.graph_snapshot_bucket_enabled
  snapshot_name = coalesce(var.graph_snapshot_bucket_name, "${var.name}-graph-snapshots-${local.account_id}-${local.region}")
}

data "aws_iam_policy_document" "graph_snapshot_key" {
  count = local.snapshot ? 1 : 0

  # The account administers the key (the KMS default), so it stays manageable and recoverable.
  statement {
    sid       = "KeyAdministration"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
  }

  # The worker uses the key only through S3 in this region.
  statement {
    sid       = "WorkerUseViaS3"
    actions   = ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = [local.worker_task_role_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${local.region}.amazonaws.com"]
    }
  }
}

resource "aws_kms_key" "graph_snapshot" {
  count                   = local.snapshot ? 1 : 0
  description             = "${var.name} graph snapshots"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.graph_snapshot_key[0].json
  tags                    = var.tags
}

resource "aws_kms_alias" "graph_snapshot" {
  count         = local.snapshot ? 1 : 0
  name          = "alias/${var.name}-graph-snapshots"
  target_key_id = aws_kms_key.graph_snapshot[0].key_id
}

resource "aws_s3_bucket" "graph_snapshot" {
  count  = local.snapshot ? 1 : 0
  bucket = local.snapshot_name
  tags   = var.tags
}

resource "aws_s3_bucket_public_access_block" "graph_snapshot" {
  count                   = local.snapshot ? 1 : 0
  bucket                  = aws_s3_bucket.graph_snapshot[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "graph_snapshot" {
  count  = local.snapshot ? 1 : 0
  bucket = aws_s3_bucket.graph_snapshot[0].id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "graph_snapshot" {
  count  = local.snapshot ? 1 : 0
  bucket = aws_s3_bucket.graph_snapshot[0].id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.graph_snapshot[0].arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_versioning" "graph_snapshot" {
  count  = local.snapshot ? 1 : 0
  bucket = aws_s3_bucket.graph_snapshot[0].id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "graph_snapshot" {
  count  = local.snapshot ? 1 : 0
  bucket = aws_s3_bucket.graph_snapshot[0].id

  rule {
    id     = "expire-replaced-snapshots"
    status = "Enabled"
    filter {
      prefix = var.graph_snapshot_prefix
    }
    noncurrent_version_expiration {
      noncurrent_days = var.graph_snapshot_noncurrent_days
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }

  depends_on = [aws_s3_bucket_versioning.graph_snapshot]
}

data "aws_iam_policy_document" "graph_snapshot_bucket" {
  count = local.snapshot ? 1 : 0

  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.graph_snapshot[0].arn, "${aws_s3_bucket.graph_snapshot[0].arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  # Every object is written with this bucket's key, never SSE-S3 or another key.
  statement {
    sid       = "DenyWrongKey"
    effect    = "Deny"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.graph_snapshot[0].arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "StringNotEqualsIfExists"
      variable = "s3:x-amz-server-side-encryption-aws-kms-key-id"
      values   = [aws_kms_key.graph_snapshot[0].arn]
    }
  }

  statement {
    sid       = "WorkerSnapshots"
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["${aws_s3_bucket.graph_snapshot[0].arn}/${var.graph_snapshot_prefix}*"]
    principals {
      type        = "AWS"
      identifiers = [local.worker_task_role_arn]
    }
  }

  statement {
    sid       = "WorkerList"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.graph_snapshot[0].arn]
    principals {
      type        = "AWS"
      identifiers = [local.worker_task_role_arn]
    }
    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["${var.graph_snapshot_prefix}*"]
    }
  }
}

resource "aws_s3_bucket_policy" "graph_snapshot" {
  count      = local.snapshot ? 1 : 0
  bucket     = aws_s3_bucket.graph_snapshot[0].id
  policy     = data.aws_iam_policy_document.graph_snapshot_bucket[0].json
  depends_on = [aws_s3_bucket_public_access_block.graph_snapshot]
}
