# The secrets are created empty, so no value ever lands in Terraform state. Set each one out of band:
#   read -rs v && printf %s "$v" | aws secretsmanager put-secret-value \
#     --secret-id <arn from the secret_arns output> --secret-string file:///dev/stdin; unset v
locals {
  secret_keys     = ["database-url", "clickhouse-url", "clickhouse-migrate-url", "graph-secret-key", "graph-rpc-secret"]
  created_secrets = toset([for k in local.secret_keys : k if !contains(keys(var.existing_secret_arns), k)])

  secret_arn = merge(
    { for k, s in aws_secretsmanager_secret.this : k => s.arn },
    var.existing_secret_arns,
  )
}

resource "aws_secretsmanager_secret" "this" {
  for_each                = local.created_secrets
  name                    = "${var.name}/${each.key}"
  kms_key_id              = var.secrets_kms_key_arn
  recovery_window_in_days = var.secret_recovery_window_in_days
  tags                    = var.tags
}
