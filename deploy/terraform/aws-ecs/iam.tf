# Three roles: the execution role (ECS pulls the image, reads the secrets and writes logs with it; it never runs
# inside a container), and one task role each for serve and the worker. The migrate task has no task role: it
# talks only to the datastores. Set create_iam_roles = false to bring roles your organization already manages.

locals {
  execution_role_arn   = var.create_iam_roles ? aws_iam_role.execution[0].arn : var.execution_role_arn
  serve_task_role_arn  = var.create_iam_roles ? aws_iam_role.task["serve"].arn : var.serve_task_role_arn
  worker_task_role_arn = var.create_iam_roles ? aws_iam_role.task["worker"].arn : var.worker_task_role_arn

  task_roles = var.create_iam_roles ? toset(["serve", "worker"]) : toset([])

  # Read-only collection in the account the tasks run in. Connectors in other accounts assume their own
  # read-only role (assume_role_arns) and get the same managed policies there.
  collector_policies = {
    for p in setproduct(local.task_roles, ["SecurityAudit", "job-function/ViewOnlyAccess"]) :
    "${p[0]}-${p[1]}" => { role = p[0], arn = "arn:${local.partition}:iam::aws:policy/${p[1]}" }
  }
}

# Fails the plan, rather than the deploy, when existing roles are expected and missing.
resource "terraform_data" "role_inputs" {
  lifecycle {
    precondition {
      condition     = var.create_iam_roles || (var.execution_role_arn != null && var.serve_task_role_arn != null && var.worker_task_role_arn != null)
      error_message = "With create_iam_roles = false, set execution_role_arn, serve_task_role_arn and worker_task_role_arn."
    }
  }
}

data "aws_iam_policy_document" "ecs_tasks_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "execution" {
  count                = var.create_iam_roles ? 1 : 0
  name                 = "${var.name}-ecs-execution"
  assume_role_policy   = data.aws_iam_policy_document.ecs_tasks_assume.json
  permissions_boundary = var.permissions_boundary_arn
  tags                 = var.tags
}

resource "aws_iam_role_policy_attachment" "execution" {
  count      = var.create_iam_roles ? 1 : 0
  role       = aws_iam_role.execution[0].name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

data "aws_iam_policy_document" "execution_secrets" {
  statement {
    actions   = ["secretsmanager:GetSecretValue"]
    resources = concat(values(local.secret_arn), values(var.extra_secrets))
  }

  dynamic "statement" {
    for_each = var.secrets_kms_key_arn == null ? [] : [1]
    content {
      actions   = ["kms:Decrypt"]
      resources = [var.secrets_kms_key_arn]
      condition {
        test     = "StringEquals"
        variable = "kms:ViaService"
        values   = ["secretsmanager.${local.region}.amazonaws.com"]
      }
    }
  }
}

resource "aws_iam_role_policy" "execution_secrets" {
  count  = var.create_iam_roles ? 1 : 0
  name   = "read-app-secrets"
  role   = aws_iam_role.execution[0].id
  policy = data.aws_iam_policy_document.execution_secrets.json
}

resource "aws_iam_role" "task" {
  for_each             = local.task_roles
  name                 = "${var.name}-${each.key}-task"
  assume_role_policy   = data.aws_iam_policy_document.ecs_tasks_assume.json
  permissions_boundary = var.permissions_boundary_arn
  tags                 = var.tags
}

# serve needs the collector identity too: the connector Test button calls the cloud from serve.
resource "aws_iam_role_policy_attachment" "collector" {
  for_each   = local.collector_policies
  role       = aws_iam_role.task[each.value.role].name
  policy_arn = each.value.arn
}

data "aws_iam_policy_document" "task_extra" {
  count = length(var.assume_role_arns) > 0 || var.cost_explorer_access ? 1 : 0

  dynamic "statement" {
    for_each = length(var.assume_role_arns) > 0 ? [1] : []
    content {
      sid       = "AssumeConnectorRoles"
      actions   = ["sts:AssumeRole"]
      resources = var.assume_role_arns
    }
  }

  dynamic "statement" {
    for_each = var.cost_explorer_access ? [1] : []
    content {
      sid       = "CostExplorerRead"
      actions   = ["ce:GetCostAndUsage"]
      resources = ["*"]
    }
  }
}

resource "aws_iam_role_policy" "task_extra" {
  for_each = length(data.aws_iam_policy_document.task_extra) > 0 ? local.task_roles : toset([])
  name     = "connectors"
  role     = aws_iam_role.task[each.key].id
  policy   = data.aws_iam_policy_document.task_extra[0].json
}
